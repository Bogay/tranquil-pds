use anyhow::Context;
use chrono::{DateTime, Utc};
use tokio_util::sync::CancellationToken;
use tracing::debug;
use tranquil_db_traits::{InfraRepository, USER_BLOCKS_COMPLETE_KEY};
use tranquil_pds::repo::{PostgresBlockStore, SweepCursor};

const BLOCK_GC_BATCH_SIZE: i64 = 1000;

pub async fn collect_unreferenced_blocks(
    infra_repo: &dyn InfraRepository,
    block_store: &PostgresBlockStore,
    written_before: DateTime<Utc>,
    shutdown: &CancellationToken,
) -> anyhow::Result<u64> {
    if infra_repo
        .get_server_config(USER_BLOCKS_COMPLETE_KEY)
        .await
        .context("failed to read user blocks marker")?
        .is_none()
    {
        debug!("User blocks are not complete, skipping block GC");
        return Ok(0);
    }

    let mut deleted = 0u64;
    let mut cursor = SweepCursor::default();
    while !shutdown.is_cancelled() {
        let page = block_store
            .sweep_unreferenced(written_before, &cursor, BLOCK_GC_BATCH_SIZE)
            .await
            .context("failed to sweep unreferenced blocks")?;
        deleted += page.deleted;
        let Some(next) = page.next else {
            break;
        };
        cursor = next;
    }
    Ok(deleted)
}
