use anyhow::Context;
use bytes::Bytes;
use cid::Cid;
use futures::{StreamExt, TryStreamExt};
use ipld_core::ipld::Ipld;
use jacquard_repo::commit::Commit;
use jacquard_repo::storage::BlockStore;
use std::str::FromStr;
use std::sync::Arc;
use tracing::{debug, error, info, warn};
use tranquil_accounts::did::publish_kem_key;
use tranquil_accounts::provision::generate_kem_key;
use tranquil_db_traits::{
    InfraRepository, KEM_KEYS_COMPLETE_KEY, RECORD_BLOB_REFS_COMPLETE_KEY, RepoRepository,
    USER_BLOCKS_COMPLETE_KEY,
};
use tranquil_pds::repo::AnyBlockStore;
use tranquil_pds::repo_ops::collect_current_repo_blocks;
use tranquil_pds::state::AppState;
use tranquil_types::{AtUri, CidLink, Did};

async fn process_repo_rev(
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
    repo_root_cid: String,
) -> Result<uuid::Uuid, uuid::Uuid> {
    let cid = Cid::from_str(&repo_root_cid).map_err(|_| user_id)?;
    let block = match block_store.get(&cid).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            tracing::warn!(user_id = %user_id, cid = %cid, "block not found for repo rev backfill");
            return Err(user_id);
        }
        Err(e) => {
            tracing::warn!(user_id = %user_id, cid = %cid, error = %e, "block store error during repo rev backfill");
            return Err(user_id);
        }
    };
    let commit = Commit::from_cbor(&block).map_err(|_| user_id)?;
    let rev = tranquil_types::Tid::from(commit.rev().clone());
    repo_repo
        .update_repo_rev(user_id, &rev)
        .await
        .map_err(|_| user_id)?;
    Ok(user_id)
}

pub async fn backfill_repo_rev(repo_repo: Arc<dyn RepoRepository>, block_store: AnyBlockStore) {
    let repos_missing_rev = match repo_repo.get_repos_without_rev().await {
        Ok(rows) => rows,
        Err(e) => {
            error!("Failed to query repos for backfill: {:?}", e);
            return;
        }
    };

    if repos_missing_rev.is_empty() {
        debug!("No repos need repo_rev backfill");
        return;
    }

    info!(
        count = repos_missing_rev.len(),
        "Backfilling repo_rev for existing repos"
    );

    let results = futures::future::join_all(repos_missing_rev.into_iter().map(|repo| {
        let repo_repo = repo_repo.clone();
        let block_store = block_store.clone();
        async move {
            process_repo_rev(
                repo_repo.as_ref(),
                &block_store,
                repo.user_id,
                repo.repo_root_cid.to_string(),
            )
            .await
        }
    }))
    .await;

    let (success, failed) = results.iter().fold((0, 0), |(s, f), r| match r {
        Ok(_) => (s + 1, f),
        Err(user_id) => {
            warn!(user_id = %user_id, "Failed to update repo_rev");
            (s, f + 1)
        }
    });

    info!(success, failed, "Completed repo_rev backfill");
}

pub async fn write_repo_user_blocks(
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
    repo_root_cid: &CidLink,
    repo_rev: Option<tranquil_types::Tid>,
) -> anyhow::Result<usize> {
    let root_cid = Cid::from_str(repo_root_cid.as_str()).context("invalid repo root cid")?;
    let walk = collect_current_repo_blocks(block_store, &root_cid).await?;
    anyhow::ensure!(
        walk.is_complete(),
        "repo walk couldn't read {} blocks",
        walk.unreadable
    );
    let rev = repo_rev.unwrap_or_else(tranquil_types::Tid::earliest);
    repo_repo
        .insert_user_blocks(user_id, &walk.block_cids, &rev)
        .await
        .context("failed to write user blocks")?;
    Ok(walk.block_cids.len())
}

pub async fn backfill_user_blocks(repo_repo: Arc<dyn RepoRepository>, block_store: AnyBlockStore) {
    let users_without_blocks = match repo_repo.get_users_without_blocks().await {
        Ok(rows) => rows,
        Err(e) => {
            error!("Failed to query users for user_blocks backfill: {:?}", e);
            return;
        }
    };

    if users_without_blocks.is_empty() {
        debug!("No users need user_blocks backfill");
        return;
    }

    info!(
        count = users_without_blocks.len(),
        "Backfilling user_blocks for existing repos"
    );

    let results = futures::future::join_all(users_without_blocks.into_iter().map(|user| {
        let repo_repo = repo_repo.clone();
        let block_store = block_store.clone();
        async move {
            let result = write_repo_user_blocks(
                repo_repo.as_ref(),
                &block_store,
                user.user_id,
                &user.repo_root_cid,
                user.repo_rev,
            )
            .await;
            (user.user_id, result)
        }
    }))
    .await;

    let (success, failed) = results
        .iter()
        .fold((0, 0), |(s, f), (user_id, result)| match result {
            Ok(count) => {
                info!(user_id = %user_id, block_count = count, "Backfilled user_blocks");
                (s + 1, f)
            }
            Err(e) => {
                warn!(user_id = %user_id, "Failed to backfill user_blocks: {e:#}");
                (s, f + 1)
            }
        });
    info!(success, failed, "Completed user_blocks backfill");
}

const BACKFILL_REPO_CONCURRENCY: usize = 16;
const BACKFILL_RECORD_CHUNK_SIZE: usize = 500;

async fn read_record_block(
    block_store: &AnyBlockStore,
    cid: &Cid,
) -> anyhow::Result<Option<Bytes>> {
    match block_store.get(cid).await {
        Ok(block) => Ok(block),
        Err(e)
            if tranquil_pds::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}")) =>
        {
            Ok(None)
        }
        Err(e) => Err(e).with_context(|| format!("failed to read block {cid}")),
    }
}

async fn read_record_blocks(
    block_store: &AnyBlockStore,
    cids: &[Cid],
) -> anyhow::Result<Vec<Option<Bytes>>> {
    match block_store.get_many(cids).await {
        Ok(blocks) => Ok(blocks),
        Err(e)
            if tranquil_pds::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}")) =>
        {
            futures::future::try_join_all(
                cids.iter().map(|cid| read_record_block(block_store, cid)),
            )
            .await
        }
        Err(e) => Err(e).context("failed to read record blocks"),
    }
}

async fn repo_blob_refs(
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
    did: &Did,
) -> anyhow::Result<Vec<(AtUri, CidLink)>> {
    let records = repo_repo
        .get_all_records(user_id)
        .await
        .context("failed to fetch records")?;

    let mut refs = Vec::new();
    for chunk in records.chunks(BACKFILL_RECORD_CHUNK_SIZE) {
        let cids = chunk
            .iter()
            .map(|record| Cid::from_str(record.record_cid.as_str()))
            .collect::<Result<Vec<_>, _>>()
            .context("unparseable record CID")?;
        let blocks = read_record_blocks(block_store, &cids).await?;

        chunk.iter().zip(blocks).for_each(|(record, block)| {
            let uri = AtUri::from_parts(did, &record.collection, &record.rkey);
            let record_ipld = block
                .as_deref()
                .and_then(|b| serde_ipld_dagcbor::from_slice::<Ipld>(b).ok());
            match record_ipld {
                Some(ipld) => refs.extend(
                    tranquil_pds::sync::import::find_blob_refs_ipld(&ipld)
                        .into_iter()
                        .map(|blob_ref| (uri.clone(), blob_ref.cid)),
                ),
                None => warn!(uri = %uri, "skipping unreadable record during blob refs backfill"),
            }
        });
    }
    Ok(refs)
}

pub async fn backfill_record_blob_refs(
    infra_repo: &dyn InfraRepository,
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
) -> anyhow::Result<()> {
    if infra_repo
        .get_server_config(RECORD_BLOB_REFS_COMPLETE_KEY)
        .await
        .context("failed to read record blob refs marker")?
        .is_some()
    {
        return Ok(());
    }

    let repos = repo_repo
        .get_all_repo_identities()
        .await
        .context("failed to list repos")?;

    info!(count = repos.len(), "Backfilling record blob references");

    futures::stream::iter(repos)
        .map(Ok)
        .try_for_each_concurrent(BACKFILL_REPO_CONCURRENCY, |repo| async move {
            let refs = repo_blob_refs(repo_repo, block_store, repo.user_id, &repo.did)
                .await
                .with_context(|| format!("failed to read record blob refs {}", repo.did))?;
            repo_repo
                .replace_record_blobs(repo.user_id, &refs)
                .await
                .with_context(|| format!("failed to write record blob refs of {}", repo.did))
        })
        .await?;

    infra_repo
        .upsert_server_config(RECORD_BLOB_REFS_COMPLETE_KEY, "1")
        .await
        .context("failed to set record blob refs marker")?;
    info!("Completed record blob refs backfill");
    Ok(())
}

async fn add_missing_user_blocks(
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
) -> anyhow::Result<()> {
    let Some(repo) = repo_repo
        .get_repo(user_id)
        .await
        .context("failed to read repo")?
    else {
        return Ok(());
    };
    write_repo_user_blocks(
        repo_repo,
        block_store,
        user_id,
        &repo.repo_root_cid,
        repo.repo_rev,
    )
    .await
    .map(drop)
}

pub async fn reconcile_user_blocks(
    infra_repo: &dyn InfraRepository,
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
) -> anyhow::Result<()> {
    if infra_repo
        .get_server_config(USER_BLOCKS_COMPLETE_KEY)
        .await
        .context("failed to read user blocks marker")?
        .is_some()
    {
        return Ok(());
    }

    let repos = repo_repo
        .get_all_repo_identities()
        .await
        .context("failed to list repos")?;

    info!(count = repos.len(), "Reconciling user blocks");

    futures::stream::iter(repos)
        .map(Ok)
        .try_for_each_concurrent(BACKFILL_REPO_CONCURRENCY, |repo| async move {
            add_missing_user_blocks(repo_repo, block_store, repo.user_id)
                .await
                .with_context(|| format!("failed to reconcile user blocks of {}", repo.did))
        })
        .await?;

    infra_repo
        .upsert_server_config(USER_BLOCKS_COMPLETE_KEY, "1")
        .await
        .context("failed to set user blocks marker")?;
    info!("Completed user blocks reconciliation");
    Ok(())
}

pub async fn add_missing_kem_key(
    state: &AppState,
    user_id: uuid::Uuid,
    did: &Did,
) -> anyhow::Result<()> {
    let user_repo = &state.repos.user;
    if user_repo
        .is_account_migrated(did)
        .await
        .context("failed to read migration status")?
    {
        return Ok(());
    }
    if user_repo
        .get_user_kem_key_by_id(user_id)
        .await
        .context("failed to read kem key")?
        .is_some()
    {
        return Ok(());
    }
    let kem_key =
        generate_kem_key().map_err(|e| anyhow::anyhow!("failed to generate kem key: {e:?}"))?;
    // TODO JOHANNA: publish before storing, so a failed publish leaves the account without a key and the next boot tries the account again.
    publish_kem_key(state, did, &kem_key.public_key)
        .await
        .map_err(|e| anyhow::anyhow!("failed to publish kem key: {e:?}"))?;
    user_repo
        .insert_user_kem_key(
            user_id,
            &kem_key.key.key_bytes,
            kem_key.key.encryption_version,
        )
        .await
        .context("failed to store kem key")
}

pub async fn backfill_kem_keys(state: &AppState) -> anyhow::Result<()> {
    let infra_repo = &state.repos.infra;
    if infra_repo
        .get_server_config(KEM_KEYS_COMPLETE_KEY)
        .await
        .context("failed to read kem keys marker")?
        .is_some()
    {
        return Ok(());
    }

    let repos = state
        .repos
        .repo
        .get_all_repo_identities()
        .await
        .context("failed to list repos")?;

    info!(count = repos.len(), "Backfilling kem keys");

    let failed = futures::stream::iter(repos)
        .map(|repo| async move {
            add_missing_kem_key(state, repo.user_id, &repo.did)
                .await
                .inspect_err(|e| warn!(did = %repo.did, "Failed to backfill kem key: {e:#}"))
        })
        .buffer_unordered(BACKFILL_REPO_CONCURRENCY)
        .filter(|result| std::future::ready(result.is_err()))
        .count()
        .await;
    anyhow::ensure!(
        failed == 0,
        "failed to backfill kem keys of {failed} accounts"
    );
    infra_repo
        .upsert_server_config(KEM_KEYS_COMPLETE_KEY, "1")
        .await
        .context("failed to set kem keys marker")?;
    info!("Completed kem keys backfill");
    Ok(())
}
