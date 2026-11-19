use anyhow::Context;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};
use tranquil_db_traits::{
    BlobRepository, BlobStorageFuture, InfraRepository, RECORD_BLOB_REFS_COMPLETE_KEY,
};
use tranquil_pds::repo_write_lock::BlobLocks;
use tranquil_pds::storage::BlobStorage;
use tranquil_types::CidLink;

const BLOB_GC_BATCH_SIZE: i64 = 500;

pub async fn collect_unreferenced_blobs(
    infra_repo: &dyn InfraRepository,
    blob_repo: &dyn BlobRepository,
    blob_store: Arc<dyn BlobStorage>,
    blob_locks: &BlobLocks,
    uploaded_before: chrono::DateTime<chrono::Utc>,
    shutdown: &CancellationToken,
) -> anyhow::Result<u64> {
    if infra_repo
        .get_server_config(RECORD_BLOB_REFS_COMPLETE_KEY)
        .await
        .context("failed to read record blob refs marker")?
        .is_none()
    {
        debug!("Record blob refs are not complete, skipping blob GC");
        return Ok(0);
    }

    let logo_cid = infra_repo
        .get_server_config("logo_cid")
        .await
        .context("failed to read logo_cid")?;
    let delete_bytes = move |key: String| -> BlobStorageFuture<'static> {
        let blob_store = Arc::clone(&blob_store);
        Box::pin(async move { blob_store.delete(&key).await.map_err(|e| e.to_string()) })
    };

    let mut deleted = 0u64;
    let mut after: Option<CidLink> = None;
    while !shutdown.is_cancelled() {
        let candidates = blob_repo
            .list_unreferenced_blobs(uploaded_before, after.as_ref(), BLOB_GC_BATCH_SIZE)
            .await
            .context("failed to list unreferenced blobs")?;
        let Some(last) = candidates.last().cloned() else {
            break;
        };
        for cid in candidates
            .iter()
            .filter(|cid| logo_cid.as_deref() != Some(cid.as_str()))
        {
            let _guard = blob_locks.lock(cid.clone()).await;
            match blob_repo
                .delete_unreferenced_blob(cid, uploaded_before, &delete_bytes)
                .await
            {
                Ok(true) => deleted += 1,
                Ok(false) => {}
                Err(e) => warn!(cid = %cid, error = %e, "Failed to collect blob"),
            }
        }
        after = Some(last);
    }
    Ok(deleted)
}
