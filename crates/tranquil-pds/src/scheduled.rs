use anyhow::Context;
use bytes::Bytes;
use cid::Cid;
use futures::{StreamExt, TryStreamExt};
use ipld_core::ipld::Ipld;
use jacquard_repo::commit::Commit;
use jacquard_repo::storage::BlockStore;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::interval;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use tranquil_db_traits::{
    BlobRepository, BlobStorageFuture, InfraRepository, RECORD_BLOB_REFS_COMPLETE_KEY,
    RepoRepository, SsoRepository, UserRepository,
};
use tranquil_storage::BlobStorage;
use tranquil_store::blockstore::CidBytes;
use tranquil_store::bloom::BloomFilter;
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
                    crate::sync::import::find_blob_refs_ipld(&ipld, 0)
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

const BLOB_GC_GRACE_HOURS: i64 = 6;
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

#[allow(clippy::too_many_arguments)]
pub async fn start_scheduled_tasks(
    user_repo: Arc<dyn UserRepository>,
    infra_repo: Arc<dyn InfraRepository>,
    blob_repo: Arc<dyn BlobRepository>,
    blob_store: Arc<dyn BlobStorage>,
    blob_locks: Arc<BlobLocks>,
    sso_repo: Arc<dyn SsoRepository>,
    repo_repo: Arc<dyn RepoRepository>,
    block_store: AnyBlockStore,
    eventlog_segments_dir: Option<std::path::PathBuf>,
    shutdown: CancellationToken,
) {
    let cfg = tranquil_config::get();
    let check_interval = Duration::from_secs(cfg.scheduled.delete_check_interval_secs);
    let blob_gc_enabled = cfg.scheduled.blob_gc_interval_secs > 0;
    let blob_gc_interval = Duration::from_secs(cfg.scheduled.blob_gc_interval_secs.max(60));
    let compaction_enabled = cfg.scheduled.compaction_interval_secs > 0;
    let reachability_enabled = cfg.scheduled.reachability_walk_interval_secs > 0;
    let archival_enabled_secs = cfg.scheduled.archival_interval_secs > 0;
    let event_retention_enabled = cfg.scheduled.event_retention_interval_secs > 0;
    let compaction_interval = Duration::from_secs(cfg.scheduled.compaction_interval_secs.max(60));
    let reachability_interval =
        Duration::from_secs(cfg.scheduled.reachability_walk_interval_secs.max(60));
    let archival_interval = Duration::from_secs(cfg.scheduled.archival_interval_secs.max(60));
    let event_retention_interval =
        Duration::from_secs(cfg.scheduled.event_retention_interval_secs.max(60));
    let event_retention_max_age = Duration::from_secs(cfg.scheduled.event_retention_max_age_secs);

    let archiver: Option<Arc<tranquil_store::archival::ContinuousArchiver>> =
        match (&eventlog_segments_dir, &cfg.scheduled.archival_dest_dir) {
            (Some(segments_dir), Some(dest_dir)) if archival_enabled_secs => {
                let sidecar_path = segments_dir
                    .parent()
                    .unwrap_or(segments_dir)
                    .join("archival.state");
                match tranquil_store::archival::LocalArchivalDestination::new(
                    std::path::PathBuf::from(dest_dir),
                ) {
                    Ok(dest) => {
                        info!(
                            dest_dir = dest_dir,
                            interval_secs = archival_interval.as_secs(),
                            "continuous archival enabled"
                        );
                        Some(Arc::new(tranquil_store::archival::ContinuousArchiver::new(
                            segments_dir.clone(),
                            sidecar_path,
                            Box::new(dest),
                        )))
                    }
                    Err(e) => {
                        error!(
                            dest_dir = dest_dir,
                            error = %e,
                            "failed to initialize archival destination, archival disabled"
                        );
                        None
                    }
                }
            }
            _ => None,
        };

    info!(
        check_interval_secs = check_interval.as_secs(),
        blob_gc_enabled,
        blob_gc_interval_secs = cfg.scheduled.blob_gc_interval_secs,
        compaction_enabled,
        compaction_interval_secs = cfg.scheduled.compaction_interval_secs,
        reachability_enabled,
        reachability_interval_secs = cfg.scheduled.reachability_walk_interval_secs,
        archival_enabled = archiver.is_some(),
        event_retention_enabled,
        event_retention_interval_secs = cfg.scheduled.event_retention_interval_secs,
        event_retention_max_age_secs = cfg.scheduled.event_retention_max_age_secs,
        "Starting scheduled tasks service"
    );

    let mut ticker = interval(check_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut blob_gc_ticker = interval(blob_gc_interval);
    blob_gc_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut compaction_ticker = interval(compaction_interval);
    compaction_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let compaction_blocklist = Arc::new(parking_lot::Mutex::new(CompactionBlocklist::new(
        Duration::from_secs(300),
    )));

    let mut reachability_ticker = interval(reachability_interval);
    reachability_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut archival_ticker = interval(archival_interval);
    archival_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut event_retention_ticker = match event_retention_enabled {
        true => {
            let mut t = interval(event_retention_interval);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            Some(t)
        }
        false => None,
    };

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                info!("Scheduled tasks service shutting down");
                break;
            }
            _ = ticker.tick() => {
                if let Err(e) = process_scheduled_deletions(user_repo.as_ref()).await {
                    error!("Error processing scheduled deletions: {}", e);
                }

                match sso_repo.cleanup_expired_sso_auth_states().await {
                    Ok(count) if count > 0 => {
                        info!(count = count, "Cleaned up expired SSO auth states");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        error!("Error cleaning up SSO auth states: {:?}", e);
                    }
                }

                match sso_repo.cleanup_expired_pending_registrations().await {
                    Ok(count) if count > 0 => {
                        info!(count = count, "Cleaned up expired SSO pending registrations");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        error!("Error cleaning up SSO pending registrations: {:?}", e);
                    }
                }

                match user_repo.cleanup_expired_handle_reservations().await {
                    Ok(count) if count > 0 => {
                        info!(count = count, "Cleaned up expired handle reservations");
                    }
                    Ok(_) => {}
                    Err(e) => {
                        error!("Error cleaning up handle reservations: {:?}", e);
                    }
                }
            }

            _ = blob_gc_ticker.tick(), if blob_gc_enabled => {
                let uploaded_before = chrono::Utc::now() - chrono::Duration::hours(BLOB_GC_GRACE_HOURS);
                match collect_unreferenced_blobs(
                    infra_repo.as_ref(),
                    blob_repo.as_ref(),
                    Arc::clone(&blob_store),
                    &blob_locks,
                    uploaded_before,
                    &shutdown,
                ).await {
                    Ok(deleted) if deleted > 0 => info!(deleted, "Blob GC pass complete"),
                    Ok(_) => {},
                    Err(e) => error!("Blob GC error: {e:#}"),
                }
            }

            _ = compaction_ticker.tick(), if compaction_enabled => {
                if let Some(store) = block_store.as_tranquil_store() {
                    let store = store.clone();
                    let threshold = cfg.scheduled.compaction_liveness_threshold;
                    let grace_ms = cfg.scheduled.compaction_grace_period_ms;
                    let blocklist = Arc::clone(&compaction_blocklist);
                    if let Err(e) = tokio::task::spawn_blocking(move || {
                        run_compaction_pass(&store, threshold, grace_ms, &blocklist)
                    }).await.unwrap_or_else(|e| Err(anyhow::anyhow!("compaction task panicked: {e}"))) {
                        error!("Compaction error: {e}");
                    }
                }
            }
            _ = reachability_ticker.tick(), if reachability_enabled => {
                if let Some(store) = block_store.as_tranquil_store() {
                    let store = store.clone();
                    let repo_repo = repo_repo.clone();
                    match tokio::task::spawn_blocking(move || {
                        run_reachability_walk(&store, repo_repo.as_ref())
                    }).await {
                        Ok(Ok(result)) => {
                            info!(
                                repos_walked = result.repos_walked,
                                blocks_visited = result.blocks_visited,
                                live_refcounted = result.live_refcounted,
                                leaked_blocks = result.leaked_blocks,
                                repaired_blocks = result.repaired_blocks,
                                phantom_files_purged = result.phantom_files_purged,
                                phantom_blocks_purged = result.phantom_blocks_purged,
                                bloom_heap_mb = result.bloom_heap_bytes / (1024 * 1024),
                                "reachability walk complete"
                            );
                        }
                        Ok(Err(e)) => error!("Reachability walk error: {e}"),
                        Err(e) => error!("Reachability walk panicked: {e}"),
                    }
                }
            }
            _ = archival_ticker.tick(), if archival_enabled_secs => {
                if let Some(ref archiver) = archiver {
                    let archiver = Arc::clone(archiver);
                    match tokio::task::spawn_blocking(move || {
                        archiver.run_pass()
                    }).await {
                        Ok(Ok(result)) if result.segments_archived > 0 => {
                            info!(
                                segments_archived = result.segments_archived,
                                bytes_archived = result.bytes_archived,
                                "archival pass complete"
                            );
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => error!("Archival pass error: {e}"),
                        Err(e) => error!("Archival task panicked: {e}"),
                    }
                }
            }
            _ = async {
                match event_retention_ticker.as_mut() {
                    Some(t) => { t.tick().await; }
                    None => std::future::pending::<()>().await,
                }
            }, if event_retention_enabled => {
                let cutoff = chrono::Utc::now()
                    - chrono::Duration::from_std(event_retention_max_age)
                        .expect("event_retention_max_age fits chrono::Duration: validated at config load");
                match repo_repo.prune_events_older_than(cutoff).await {
                    Ok(count) if count.is_zero() => {
                        debug!("event retention: nothing past cutoff");
                    }
                    Ok(count) => {
                        info!(deleted = count.count(), unit = count.unit(), "event retention prune complete");
                    }
                    Err(e) => error!(error = %e, "event retention error"),
                }
            }
        }
    }
}

pub struct CompactionBlocklist {
    entries: std::collections::HashMap<tranquil_store::blockstore::DataFileId, std::time::Instant>,
    cool_off: Duration,
}

impl CompactionBlocklist {
    pub fn new(cool_off: Duration) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            cool_off,
        }
    }

    pub fn record_failure(&mut self, file_id: tranquil_store::blockstore::DataFileId) {
        self.entries.insert(file_id, std::time::Instant::now());
    }

    pub fn is_blocked(&self, file_id: tranquil_store::blockstore::DataFileId) -> bool {
        self.entries
            .get(&file_id)
            .is_some_and(|recorded| recorded.elapsed() < self.cool_off)
    }

    pub fn prune_expired(&mut self) {
        let cool_off = self.cool_off;
        self.entries
            .retain(|_, recorded| recorded.elapsed() < cool_off);
    }
}

fn run_compaction_pass(
    store: &tranquil_store::blockstore::TranquilBlockStore<
        tranquil_store::RealIO,
        tranquil_store::SystemClock,
    >,
    liveness_threshold: f64,
    grace_period_ms: u64,
    blocklist: &parking_lot::Mutex<CompactionBlocklist>,
) -> anyhow::Result<()> {
    blocklist.lock().prune_expired();

    match store.cleanup_gc_meta() {
        Ok(0) => {}
        Ok(n) => info!(count = n, "cleaned up stale gc_meta entries"),
        Err(e) => warn!(error = %e, "gc_meta cleanup failed, continuing"),
    }

    let liveness_map = store
        .compaction_liveness(grace_period_ms)
        .context("failed to compute liveness")?;

    let candidate = liveness_map
        .iter()
        .filter(|(fid, info)| {
            info.total_blocks > 0
                && info.ratio() < liveness_threshold
                && !blocklist.lock().is_blocked(**fid)
        })
        .min_by(|(_, a), (_, b)| {
            a.ratio()
                .partial_cmp(&b.ratio())
                .unwrap_or(std::cmp::Ordering::Equal)
        });

    match candidate {
        None => {
            debug!("Compaction: no files below liveness threshold");
            Ok(())
        }
        Some((&file_id, info)) => {
            info!(
                file_id = %file_id,
                liveness = format!("{:.1}%", info.ratio() * 100.0),
                live_blocks = info.live_blocks,
                total_blocks = info.total_blocks,
                "compacting data file"
            );
            match store.compact_file(file_id, grace_period_ms) {
                Ok(tranquil_store::blockstore::CompactionResult::Compacted(stats)) => {
                    info!(
                        file_id = %stats.file_id,
                        reclaimed_bytes = stats.reclaimed_bytes,
                        live_blocks = stats.live_blocks,
                        dead_blocks = stats.dead_blocks,
                        "compaction complete"
                    );
                    Ok(())
                }
                Ok(tranquil_store::blockstore::CompactionResult::Purged {
                    file_id,
                    phantom_blocks,
                }) => {
                    warn!(
                        file_id = %file_id,
                        phantom_blocks,
                        "compaction target missing on disk, purged phantom index entries"
                    );
                    Ok(())
                }
                Err(tranquil_store::blockstore::CompactionError::ActiveFileCannotBeCompacted) => {
                    debug!(file_id = %file_id, "skipped active file");
                    Ok(())
                }
                Err(e) => {
                    blocklist.lock().record_failure(file_id);
                    Err(anyhow::anyhow!("compaction failed: {e}"))
                }
            }
        }
    }
}

async fn process_scheduled_deletions(user_repo: &dyn UserRepository) -> anyhow::Result<()> {
    let accounts_to_delete = user_repo
        .get_accounts_scheduled_for_deletion(100)
        .await
        .context("DB error fetching accounts to delete")?;

    if accounts_to_delete.is_empty() {
        debug!("No accounts scheduled for deletion");
        return Ok(());
    }

    info!(
        count = accounts_to_delete.len(),
        "Processing scheduled account deletions"
    );

    futures::future::join_all(accounts_to_delete.into_iter().map(|account| async move {
        let result = delete_account_data(user_repo, account.id, &account.did).await;
        (account.did, account.handle, result)
    }))
    .await
    .into_iter()
    .for_each(|(did, handle, result)| match result {
        Ok(()) => info!(did = %did, handle = %handle, "Successfully deleted scheduled account"),
        Err(e) => {
            warn!(did = %did, handle = %handle, error = %e, "Failed to delete scheduled account")
        }
    });

    Ok(())
}

async fn delete_account_data(
    user_repo: &dyn UserRepository,
    user_id: uuid::Uuid,
    did: &Did,
) -> anyhow::Result<()> {
    user_repo
        .delete_account_with_firehose(user_id, did)
        .await
        .context("Failed to delete account")?;

    info!(did = %did, "Deleted account data");

    Ok(())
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

pub struct ReachabilityResult {
    pub repos_walked: u64,
    pub blocks_visited: u64,
    pub live_refcounted: u64,
    pub leaked_blocks: u64,
    pub repaired_blocks: u64,
    pub bloom_heap_bytes: usize,
    pub phantom_files_purged: u64,
    pub phantom_blocks_purged: u64,
}

const REPO_PAGE_SIZE: i64 = 500;
const BLOOM_FALSE_POSITIVE_RATE: f64 = 0.01;

fn cid_to_bytes(cid: &Cid) -> anyhow::Result<CidBytes> {
    cid.to_bytes()
        .try_into()
        .map_err(|_| anyhow::anyhow!("CID byte length mismatch for {cid}"))
}

fn walk_repo_dag_sync(
    store: &tranquil_store::blockstore::TranquilBlockStore<
        tranquil_store::RealIO,
        tranquil_store::SystemClock,
    >,
    head_cid: &Cid,
    reachable: &mut std::collections::HashSet<CidBytes>,
    phantom_files: &mut std::collections::HashSet<tranquil_store::blockstore::DataFileId>,
) -> anyhow::Result<()> {
    let mut to_visit = vec![cid_to_bytes(head_cid)?];

    while let Some(cid_bytes) = to_visit.pop() {
        if !reachable.insert(cid_bytes) {
            continue;
        }

        let block = match store.get_block_sync(&cid_bytes) {
            Ok(Some(b)) => b,
            Ok(None) => {
                tracing::warn!(
                    ?cid_bytes,
                    "referenced block missing during reachability walk"
                );
                continue;
            }
            Err(e) => {
                let Some(entry) = store.block_index().get(&cid_bytes) else {
                    tracing::warn!(
                        ?cid_bytes,
                        error = %e,
                        "reachability walk: index entry vanished between read attempt and re-check"
                    );
                    continue;
                };
                let file_path = store.data_file_path(entry.location.file_id);
                match file_path.try_exists() {
                    Ok(false) => {
                        tracing::warn!(
                            ?cid_bytes,
                            file_id = %entry.location.file_id,
                            error = %e,
                            "indexed block points at missing data file, scheduling phantom purge"
                        );
                        phantom_files.insert(entry.location.file_id);
                        continue;
                    }
                    Ok(true) => {
                        return Err(anyhow::anyhow!(
                            "reachability walk read error on present data file {}: {e}",
                            entry.location.file_id
                        ));
                    }
                    Err(probe_err) => {
                        tracing::warn!(
                            ?cid_bytes,
                            file_id = %entry.location.file_id,
                            existence_probe_error = %probe_err,
                            "could not probe data file existence after read error"
                        );
                        return Err(anyhow::anyhow!(
                            "reachability walk read error on file {}: {e}",
                            entry.location.file_id
                        ));
                    }
                }
            }
        };

        if let Ok(commit) = Commit::from_cbor(&block) {
            to_visit.push(cid_to_bytes(&commit.data)?);
            if let Some(prev) = &commit.prev {
                to_visit.push(cid_to_bytes(prev)?);
            }
        } else if let Ok(Ipld::Map(ref obj)) = serde_ipld_dagcbor::from_slice::<Ipld>(&block) {
            if let Some(Ipld::Link(left_cid)) = obj.get("l")
                && let Ok(bytes) = <CidBytes>::try_from(left_cid.to_bytes().as_slice())
            {
                to_visit.push(bytes);
            }
            if let Some(Ipld::List(entries)) = obj.get("e") {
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
                                Ipld::Link(link_cid) => {
                                    <CidBytes>::try_from(link_cid.to_bytes().as_slice()).ok()
                                }
                                _ => None,
                            })
                    })
                    .for_each(|bytes| to_visit.push(bytes));
            }
        }
    }

    Ok(())
}

fn paginate_repos(
    rt: &tokio::runtime::Handle,
    repo_repo: &dyn RepoRepository,
    mut each_page: impl FnMut(&[tranquil_db_traits::RepoListItem]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut cursor_did: Option<Did> = None;

    std::iter::from_fn(|| {
        let page = rt
            .block_on(repo_repo.list_repos_paginated(cursor_did.as_ref(), REPO_PAGE_SIZE))
            .context("failed to list repos");
        match &page {
            Ok(p) => {
                cursor_did = p.last().map(|r| r.did.clone());
                cursor_did.as_ref().map(|_| page)
            }
            Err(_) => Some(page),
        }
    })
    .try_for_each(|page| each_page(&page?))
}

pub fn run_reachability_walk(
    store: &tranquil_store::blockstore::TranquilBlockStore<
        tranquil_store::RealIO,
        tranquil_store::SystemClock,
    >,
    repo_repo: &dyn RepoRepository,
) -> anyhow::Result<ReachabilityResult> {
    let rt = tokio::runtime::Handle::current();

    let approx_blocks = store.approximate_block_count();

    const MAX_PREALLOC: usize = 64_000_000;
    let mut visited = std::collections::HashSet::with_capacity(
        usize::try_from(approx_blocks)
            .unwrap_or(0)
            .min(MAX_PREALLOC),
    );

    info!(approx_blocks, "reachability walk starting");

    let mut repos_walked: u64 = 0;
    let mut seen_heads: std::collections::HashMap<Did, CidLink> = std::collections::HashMap::new();
    let mut phantom_files: std::collections::HashSet<tranquil_store::blockstore::DataFileId> =
        std::collections::HashSet::new();

    paginate_repos(&rt, repo_repo, |page| {
        page.iter().try_for_each(|repo| -> anyhow::Result<()> {
            let cid =
                Cid::from_str(repo.repo_root_cid.as_str()).context("invalid repo_root_cid")?;
            seen_heads.insert(repo.did.clone(), repo.repo_root_cid.clone());
            walk_repo_dag_sync(store, &cid, &mut visited, &mut phantom_files)?;
            repos_walked = repos_walked.saturating_add(1);
            if repos_walked.is_multiple_of(1000) {
                info!(
                    repos_walked,
                    blocks_so_far = visited.len(),
                    "reachability walk progress"
                );
            }
            Ok(())
        })
    })?;

    let blocks_visited = u64::try_from(visited.len()).unwrap_or(u64::MAX);

    let mut reachable =
        BloomFilter::with_capacity_and_fpr(blocks_visited.max(1024), BLOOM_FALSE_POSITIVE_RATE);
    visited.iter().for_each(|cid| reachable.insert(cid));
    drop(visited);

    let mut stale_repos: u64 = 0;
    paginate_repos(&rt, repo_repo, |page| {
        let stale: Vec<_> = page
            .iter()
            .filter(|repo| seen_heads.get(&repo.did) != Some(&repo.repo_root_cid))
            .collect();
        stale.iter().try_for_each(|repo| -> anyhow::Result<()> {
            let cid =
                Cid::from_str(repo.repo_root_cid.as_str()).context("invalid repo_root_cid")?;
            let mut extra = std::collections::HashSet::new();
            walk_repo_dag_sync(store, &cid, &mut extra, &mut phantom_files)?;
            extra.iter().for_each(|c| reachable.insert(c));
            seen_heads.insert(repo.did.clone(), repo.repo_root_cid.clone());
            stale_repos = stale_repos.saturating_add(1);
            Ok(())
        })
    })?;

    info!(
        repos_walked,
        blocks_visited,
        stale_repos,
        bloom_heap_mb = reachable.heap_bytes() / (1024 * 1024),
        "DAG traversal complete, quiescing blockstore for leak scan"
    );

    let (_snapshot, quiesce_guard) = store
        .quiesce()
        .map_err(|e| anyhow::anyhow!("failed to quiesce blockstore: {e}"))?;

    let mut quiesced_stale: u64 = 0;
    paginate_repos(&rt, repo_repo, |page| {
        page.iter()
            .filter(|repo| seen_heads.get(&repo.did) != Some(&repo.repo_root_cid))
            .try_for_each(|repo| -> anyhow::Result<()> {
                let cid =
                    Cid::from_str(repo.repo_root_cid.as_str()).context("invalid repo_root_cid")?;
                let mut extra = std::collections::HashSet::new();
                walk_repo_dag_sync(store, &cid, &mut extra, &mut phantom_files)?;
                extra.iter().for_each(|c| reachable.insert(c));
                quiesced_stale = quiesced_stale.saturating_add(1);
                Ok(())
            })
    })?;

    if quiesced_stale > 0 {
        info!(
            quiesced_stale,
            "caught additional stale repos during quiesced re-walk"
        );
    }

    let (leaked, live_refcounted) = store
        .find_leaked_refcounts(|cid| reachable.contains(cid))
        .map_err(|e| anyhow::anyhow!("failed to scan index: {e}"))?;
    let leaked_blocks = u64::try_from(leaked.len()).unwrap_or(u64::MAX);
    let bloom_heap_bytes = reachable.heap_bytes();
    drop(reachable);

    quiesce_guard.resume();

    let repaired_blocks = match leaked.is_empty() {
        true => 0,
        false => {
            warn!(
                leaked_blocks,
                "reachability walk found leaked refcounts, repairing"
            );
            store
                .repair_leaked_refcounts(&leaked)
                .map_err(|e| anyhow::anyhow!("failed to repair leaked refcounts: {e}"))?
        }
    };

    let phantom_files_purged = u64::try_from(phantom_files.len()).unwrap_or(u64::MAX);
    let phantom_blocks_purged = phantom_files
        .iter()
        .map(|fid| store.block_index().purge_by_file_id(*fid))
        .sum::<u64>();

    if phantom_files_purged > 0 {
        warn!(
            phantom_files_purged,
            phantom_blocks_purged, "purged phantom index entries from unreadable data files"
        );
    }

    Ok(ReachabilityResult {
        repos_walked,
        blocks_visited,
        live_refcounted,
        leaked_blocks,
        repaired_blocks,
        bloom_heap_bytes,
        phantom_files_purged,
        phantom_blocks_purged,
    })
}
