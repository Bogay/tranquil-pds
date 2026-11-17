use anyhow::Context;
use bytes::Bytes;
use cid::Cid;
use futures::{StreamExt, TryStreamExt};
use ipld_core::ipld::Ipld;
use jacquard_repo::commit::Commit;
use jacquard_repo::storage::BlockStore;
use std::str::FromStr;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use tranquil_db_traits::{
    BlobRepository, BlobStorageFuture, InfraRepository, RECORD_BLOB_REFS_COMPLETE_KEY,
    RepoRepository,
};
use tranquil_storage::BlobStorage;
use tranquil_types::{AtUri, CidLink, Did};

use crate::repo::AnyBlockStore;
use crate::repo_write_lock::BlobLocks;
use crate::sync::car::encode_car_header;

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
    let rev = crate::types::Tid::from(commit.rev().clone());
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

async fn process_user_blocks(
    repo_repo: &dyn RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
    repo_root_cid: String,
    repo_rev: Option<crate::types::Tid>,
) -> Result<(uuid::Uuid, usize), uuid::Uuid> {
    let root_cid = Cid::from_str(&repo_root_cid).map_err(|_| user_id)?;
    let walk = collect_current_repo_blocks(block_store, &root_cid)
        .await
        .map_err(|_| user_id)?;
    if !walk.is_complete() {
        error!(
            user_id = %user_id,
            unreadable = walk.unreadable,
            "user_blocks backfill recorded an incomplete set becuase the walk couldn't read every block"
        );
    }
    let block_cids = walk.block_cids;
    if block_cids.is_empty() {
        return Err(user_id);
    }
    let count = block_cids.len();
    let rev = repo_rev.unwrap_or_else(crate::types::Tid::earliest);
    repo_repo
        .insert_user_blocks(user_id, &block_cids, &rev)
        .await
        .map_err(|_| user_id)?;
    Ok((user_id, count))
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
            process_user_blocks(
                repo_repo.as_ref(),
                &block_store,
                user.user_id,
                user.repo_root_cid.to_string(),
                user.repo_rev,
            )
            .await
        }
    }))
    .await;

    let (success, failed) = results.iter().fold((0, 0), |(s, f), r| match r {
        Ok((user_id, count)) => {
            info!(user_id = %user_id, block_count = count, "Backfilled user_blocks");
            (s + 1, f)
        }
        Err(user_id) => {
            warn!(user_id = %user_id, "Failed to backfill user_blocks");
            (s, f + 1)
        }
    });

    info!(success, failed, "Completed user_blocks backfill");
}

// When a walk couldn't read every block,
// what comes back is a subset of the reachable set
// ...and the complement of a subset is *not* the unreachable set.
// So callers check `is_complete` before they prune
// or one unreadable block is enough to delete live rows.
//
// The count only covers a block that the store reports as missing or corrupt,
// whereas a block whose bytes decode as neither commit or MST node ends
// traversal without counting
// so `is_complete` is necessary for a prune and not sufficient.
pub struct RepoWalk {
    pub block_cids: Vec<Vec<u8>>,
    pub unreadable: usize,
}

impl RepoWalk {
    pub fn is_complete(&self) -> bool {
        self.unreadable == 0
    }
}

pub async fn collect_current_repo_blocks(
    block_store: &AnyBlockStore,
    head_cid: &Cid,
) -> anyhow::Result<RepoWalk> {
    let mut block_cids: Vec<Vec<u8>> = Vec::new();
    let mut to_visit = vec![*head_cid];
    let mut visited = std::collections::HashSet::new();
    let mut unreadable = 0usize;

    while let Some(cid) = to_visit.pop() {
        if visited.contains(&cid) {
            continue;
        }
        visited.insert(cid);
        block_cids.push(cid.to_bytes());

        let block = match block_store.get(&cid).await {
            Ok(Some(b)) => b,
            Ok(None) => {
                warn!(cid = %cid, "block missing during repo walk, so its subtree stays unvisited");
                unreadable += 1;
                continue;
            }
            Err(e) if crate::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}")) => {
                warn!(cid = %cid, error = %format!("{e:#}"), "skipping corrupt block during repo walk");
                unreadable += 1;
                continue;
            }
            Err(e) => anyhow::bail!("Failed to get block {}: {:?}", cid, e),
        };

        if let Ok(commit) = Commit::from_cbor(&block) {
            to_visit.push(commit.data);
        } else if let Ok(Ipld::Map(ref obj)) = serde_ipld_dagcbor::from_slice::<Ipld>(&block) {
            if let Some(Ipld::Link(left_cid)) = obj.get("l") {
                to_visit.push(*left_cid);
            }
            if let Some(Ipld::List(entries)) = obj.get("e") {
                to_visit.extend(
                    entries
                        .iter()
                        .filter_map(|entry| match entry {
                            Ipld::Map(entry_obj) => Some(entry_obj),
                            _ => None,
                        })
                        .flat_map(|entry_obj| {
                            [entry_obj.get("t"), entry_obj.get("v")]
                                .into_iter()
                                .flatten()
                                .filter_map(|v| match v {
                                    Ipld::Link(cid) => Some(*cid),
                                    _ => None,
                                })
                        }),
                );
            }
        }
    }

    Ok(RepoWalk {
        block_cids,
        unreadable,
    })
}

const BACKFILL_REPO_CONCURRENCY: usize = 16;
const BACKFILL_RECORD_CHUNK_SIZE: usize = 500;

async fn read_record_block(
    block_store: &AnyBlockStore,
    cid: &Cid,
) -> anyhow::Result<Option<Bytes>> {
    match block_store.get(cid).await {
        Ok(block) => Ok(block),
        Err(e) if crate::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}")) => {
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
        Err(e) if crate::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}")) => {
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
                    crate::sync::import::find_blob_refs_ipld(&ipld)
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

const CAR_BLOCK_BATCH_SIZE: usize = 500;

#[derive(Debug)]
pub enum RepoCarError {
    MissingBlocks(Vec<Cid>),
    Source(anyhow::Error),
}

impl RepoCarError {
    pub fn is_repairable(&self) -> bool {
        match self {
            Self::MissingBlocks(_) => true,
            Self::Source(e) => {
                crate::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}"))
            }
        }
    }
}

impl std::fmt::Display for RepoCarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingBlocks(cids) => write!(
                f,
                "repo CAR is incomplete: {} block(s) referenced by the MST are missing from storage. First 5: {}",
                cids.len(),
                cids.iter()
                    .take(5)
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Source(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for RepoCarError {}

impl From<anyhow::Error> for RepoCarError {
    fn from(e: anyhow::Error) -> Self {
        Self::Source(e)
    }
}

pub async fn generate_repo_car(
    block_store: &AnyBlockStore,
    head_cid: &Cid,
) -> Result<Vec<u8>, RepoCarError> {
    let block_cids_bytes = collect_current_repo_blocks(block_store, head_cid)
        .await?
        .block_cids;
    let block_cids: Vec<Cid> = block_cids_bytes
        .iter()
        .filter_map(|b| match Cid::try_from(b.as_slice()) {
            Ok(cid) => Some(cid),
            Err(e) => {
                tracing::warn!(error = %e, "skipping unparseable CID in CAR generation");
                None
            }
        })
        .collect();

    let mut car_bytes = encode_car_header(head_cid).context("Failed to encode CAR header")?;

    for chunk in block_cids.chunks(CAR_BLOCK_BATCH_SIZE) {
        let blocks = block_store
            .get_many(chunk)
            .await
            .context("Failed to fetch blocks")?;

        let missing: Vec<Cid> = chunk
            .iter()
            .zip(blocks.iter())
            .filter_map(|(cid, block_opt)| block_opt.is_none().then_some(*cid))
            .collect();
        if !missing.is_empty() {
            return Err(RepoCarError::MissingBlocks(missing));
        }

        chunk
            .iter()
            .zip(blocks.iter())
            .filter_map(|(cid, block_opt)| block_opt.as_ref().map(|block| (cid, block)))
            .for_each(|(cid, block)| car_bytes.extend(encode_car_block(cid, block)));
    }

    Ok(car_bytes)
}

fn encode_car_block(cid: &Cid, block: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let cid_bytes = cid.to_bytes();
    let total_len = cid_bytes.len() + block.len();
    let mut writer = Vec::new();
    crate::sync::car::write_varint(&mut writer, u64::try_from(total_len).expect("len fits u64"))
        .expect("Writing to Vec<u8> should never fail");
    writer
        .write_all(&cid_bytes)
        .expect("Writing to Vec<u8> should never fail");
    writer
        .write_all(block)
        .expect("Writing to Vec<u8> should never fail");
    writer
}

pub async fn generate_repo_car_from_user_blocks(
    repo_repo: &dyn tranquil_db_traits::RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
    _head_cid: &Cid,
) -> Result<Vec<u8>, RepoCarError> {
    use std::str::FromStr;

    let repo_root_cid_str: String = repo_repo
        .get_repo_root_cid_by_user_id(user_id)
        .await
        .context("Failed to fetch repo")?
        .ok_or_else(|| anyhow::anyhow!("Repository not found"))?
        .to_string();

    let actual_head_cid = Cid::from_str(&repo_root_cid_str).context("Invalid repo_root_cid")?;

    generate_repo_car(block_store, &actual_head_cid).await
}
