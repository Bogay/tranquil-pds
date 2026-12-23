use crate::api::error::ApiError;
use crate::cid_types::{CommitCid, MstRootCid, RecordCid};
use crate::repo::{AnyBlockStore, TrackingBlockStore};
use crate::state::AppState;
use crate::types::{Did, Handle, Nsid, Rkey};
use backon::{ExponentialBuilder, Retryable};
use bytes::Bytes;
use cid::Cid;
use ipld_core::ipld::Ipld;
use jacquard_repo::commit::Commit;
use jacquard_repo::mst::util::compute_cid;
use jacquard_repo::mst::{Mst, NodeData};
use jacquard_repo::storage::BlockStore;
use k256::ecdsa::SigningKey;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::OwnedMutexGuard;
use tracing::{error, warn};
use uuid::Uuid;

#[derive(Debug)]
pub enum CommitError {
    InvalidDid(String),
    SigningFailed(String),
    SerializationFailed(String),
    KeyNotFound,
    KeyDecryptionFailed(String),
    InvalidKey(String),
    BlockStoreFailed(String),
    RepoNotFound,
    ConcurrentModification,
    DatabaseError(String),
    UserNotFound,
    CommitParseFailed(String),
    MstOperationFailed(String),
    RecordSerializationFailed(String),
    InvalidCid(String),
    RecordAlreadyExists(String),
    CommitTooLarge(usize),
    TooManyOps(usize),
    RevOverflow(String),
    BlobNotFound(crate::types::CidLink),
}

impl std::fmt::Display for CommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDid(e) => write!(f, "Invalid DID: {}", e),
            Self::SigningFailed(e) => write!(f, "Failed to sign commit: {}", e),
            Self::SerializationFailed(e) => write!(f, "Failed to serialize signed commit: {}", e),
            Self::KeyNotFound => write!(f, "Signing key not found"),
            Self::KeyDecryptionFailed(e) => write!(f, "Failed to decrypt signing key: {}", e),
            Self::InvalidKey(e) => write!(f, "Invalid signing key: {}", e),
            Self::BlockStoreFailed(e) => write!(f, "Block store operation failed: {}", e),
            Self::RepoNotFound => write!(f, "Repo not found"),
            Self::ConcurrentModification => {
                write!(f, "Repo has been modified since last read")
            }
            Self::DatabaseError(e) => write!(f, "Database error: {}", e),
            Self::UserNotFound => write!(f, "User not found"),
            Self::CommitParseFailed(e) => write!(f, "Failed to parse commit: {}", e),
            Self::MstOperationFailed(e) => write!(f, "MST operation failed: {}", e),
            Self::RecordSerializationFailed(e) => {
                write!(f, "Failed to serialize record: {}", e)
            }
            Self::InvalidCid(e) => write!(f, "Invalid CID: {}", e),
            Self::RecordAlreadyExists(key) => write!(f, "Record already exists at {}", key),
            Self::CommitTooLarge(size) => write!(
                f,
                "Commit blocks total {size} bytes; maximum size is {MAX_COMMIT_BLOCK_BYTES} bytes"
            ),
            Self::TooManyOps(count) => {
                write!(f, "Commit has {count} ops; maximum is {MAX_COMMIT_OPS}")
            }
            Self::RevOverflow(e) => write!(f, "Failed to advance commit rev: {e}"),
            Self::BlobNotFound(cid) => write!(f, "Could not find blob: {cid}"),
        }
    }
}

impl std::error::Error for CommitError {}

impl From<CommitError> for ApiError {
    fn from(err: CommitError) -> Self {
        match err {
            CommitError::ConcurrentModification => {
                ApiError::InvalidSwap(Some("Repo has been modified".into()))
            }
            CommitError::RepoNotFound => ApiError::RepoNotFound(None),
            CommitError::UserNotFound => ApiError::RepoNotFound(Some("User not found".into())),
            CommitError::RecordAlreadyExists(key) => {
                ApiError::InvalidRequest(format!("Record already exists at {key}"))
            }
            err @ (CommitError::CommitTooLarge(_) | CommitError::TooManyOps(_)) => {
                ApiError::InvalidRequest(err.to_string())
            }
            err @ CommitError::BlobNotFound(_) => ApiError::BlobRefNotFound(err.to_string()),
            other => {
                error!("Commit failed: {}", other);
                ApiError::InternalError(Some("Failed to commit changes".into()))
            }
        }
    }
}

pub async fn get_current_root_cid(state: &AppState, user_id: Uuid) -> Result<CommitCid, ApiError> {
    let root_cid_str = state
        .repos
        .repo
        .get_repo_root_cid_by_user_id(user_id)
        .await
        .map_err(|e| {
            error!("DB error fetching repo root: {}", e);
            ApiError::InternalError(None)
        })?
        .ok_or_else(|| ApiError::InternalError(Some("Repo root not found".into())))?;
    CommitCid::from_str(&root_cid_str)
        .map_err(|_| ApiError::InternalError(Some("Invalid repo root CID".into())))
}

use crate::types::AtUri;
use tranquil_db_traits::{Backlink, BacklinkPath};

pub(crate) fn extract_backlink_targets(record: &Value) -> Vec<(BacklinkPath, String)> {
    let record_type = record
        .get("$type")
        .and_then(|v| v.as_str())
        .unwrap_or_default();

    match record_type {
        "app.bsky.graph.follow" | "app.bsky.graph.block" => record
            .get("subject")
            .and_then(|v| v.as_str())
            .filter(|s| s.starts_with("did:"))
            .map(|subject| vec![(BacklinkPath::Subject, subject.to_string())])
            .unwrap_or_default(),
        "app.bsky.feed.like" | "app.bsky.feed.repost" => record
            .get("subject")
            .and_then(|v| v.get("uri"))
            .and_then(|v| v.as_str())
            .filter(|s| s.starts_with("at://"))
            .map(|subject_uri| vec![(BacklinkPath::SubjectUri, subject_uri.to_string())])
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

// TODO: it really really should not be necessary to extract backlinks and store those.
// especially not in a way that isnt generic.
// figure out what the fuck is going on here
// (lewis do you remember why you did this???)
//
// no :3 - Lewis
pub fn extract_backlinks(uri: &AtUri, record: &Value) -> Vec<Backlink> {
    extract_backlink_targets(record)
        .into_iter()
        .map(|(path, link_to)| Backlink {
            uri: uri.clone(),
            path,
            link_to,
        })
        .collect()
}

pub struct ParentCommit {
    cid: CommitCid,
    block: Bytes,
    data_cid: MstRootCid,
    rev: crate::types::Tid,
}

impl ParentCommit {
    pub fn parse(cid: CommitCid, block: Bytes) -> Result<Self, CommitError> {
        let commit =
            Commit::from_cbor(&block).map_err(|e| CommitError::CommitParseFailed(e.to_string()))?;
        let data_cid =
            MstRootCid::try_new(commit.data).map_err(|e| CommitError::InvalidCid(e.to_string()))?;
        let rev = crate::types::Tid::from(commit.rev().clone());
        Ok(Self {
            cid,
            block,
            data_cid,
            rev,
        })
    }

    pub fn cid(&self) -> CommitCid {
        self.cid
    }

    pub fn block(&self) -> &Bytes {
        &self.block
    }

    pub fn data_cid(&self) -> MstRootCid {
        self.data_cid
    }

    pub fn next_rev(&self) -> Result<crate::types::NextRev, CommitError> {
        crate::types::NextRev::try_after(&self.rev)
            .map_err(|e| CommitError::RevOverflow(e.to_string()))
    }
}

pub struct RepoWriteContext {
    pub tracking_store: TrackingBlockStore,
    pub parent: ParentCommit,
    pub write_lock: OwnedMutexGuard<()>,
}

pub struct FinalizeParams<'a> {
    pub did: &'a Did,
    pub user_id: Uuid,
    pub controller_did: Option<&'a Did>,
    pub delegation_detail: Option<serde_json::Value>,
    pub ops: Vec<RecordOp>,
}

pub async fn begin_repo_write(
    state: &AppState,
    user_id: Uuid,
    swap_commit: Option<&str>,
) -> Result<(RepoWriteContext, Mst<TrackingBlockStore>), ApiError> {
    let write_lock = state.repo_write_locks.lock(user_id).await;

    let root_cid_str = state
        .repos
        .repo
        .get_repo_root_cid_by_user_id(user_id)
        .await
        .map_err(|e| {
            error!("DB error fetching repo root: {}", e);
            ApiError::InternalError(None)
        })?
        .ok_or_else(|| ApiError::InternalError(Some("Repo root not found".into())))?;

    let current_root_cid = CommitCid::from_str(root_cid_str.as_str())
        .map_err(|_| ApiError::InternalError(Some("Invalid repo root CID".into())))?;

    if let Some(expected) = swap_commit {
        let expected_cid = CommitCid::from_str(expected)
            .map_err(|_| ApiError::InvalidSwap(Some("Invalid swap commit CID".into())))?;
        if expected_cid != current_root_cid {
            return Err(ApiError::InvalidSwap(Some("Repo has been modified".into())));
        }
    }

    let commit_bytes = state
        .block_store
        .get(current_root_cid.as_cid())
        .await
        .map_err(|e| {
            error!("Failed to load commit block: {}", e);
            ApiError::InternalError(None)
        })?
        .ok_or_else(|| ApiError::InternalError(Some("Commit block not found".into())))?;

    let parent = ParentCommit::parse(current_root_cid, commit_bytes).map_err(|e| {
        error!("Failed to parse commit: {}", e);
        ApiError::InternalError(None)
    })?;

    let tracking_store = TrackingBlockStore::new(state.block_store.clone());
    let mst = Mst::load(
        Arc::new(tracking_store.clone()),
        parent.data_cid().into_cid(),
        None,
    );

    let ctx = RepoWriteContext {
        tracking_store,
        parent,
        write_lock,
    };

    Ok((ctx, mst))
}

pub async fn repair_repo_structure(
    state: &AppState,
    user_id: Uuid,
) -> Result<tranquil_blockstore::RepairOutcome, ApiError> {
    let _write_lock = state.repo_write_locks.lock(user_id).await;

    let root_cid_str = state
        .repos
        .repo
        .get_repo_root_cid_by_user_id(user_id)
        .await
        .map_err(|e| {
            error!("repair: DB error fetching repo root: {}", e);
            ApiError::InternalError(None)
        })?
        .ok_or_else(|| ApiError::InternalError(Some("Repo root not found".into())))?;
    let current_root_cid = Cid::from_str(root_cid_str.as_str())
        .map_err(|_| ApiError::InternalError(Some("Invalid repo root CID".into())))?;

    let commit_bytes = state
        .block_store
        .get(&current_root_cid)
        .await
        .map_err(|e| {
            error!("repair: failed to load commit block: {}", e);
            ApiError::InternalError(None)
        })?
        .ok_or_else(|| ApiError::InternalError(Some("Commit block not found".into())))?;
    let commit = Commit::from_cbor(&commit_bytes).map_err(|e| {
        error!("repair: failed to parse commit: {}", e);
        ApiError::InternalError(None)
    })?;
    let data_root = commit.data;
    let repo_rev = crate::types::Tid::from(commit.rev().clone());

    let records = state
        .repos
        .repo
        .get_all_records(user_id)
        .await
        .map_err(|e| {
            error!("repair: get_all_records failed: {}", e);
            ApiError::InternalError(None)
        })?;
    let entries: Vec<(String, Cid)> = records
        .into_iter()
        .filter_map(|r| {
            Cid::from_str(r.record_cid.as_str())
                .ok()
                .map(|cid| (format!("{}/{}", r.collection, r.rkey), cid))
        })
        .collect();

    warn!(
        user_id = %user_id,
        records = entries.len(),
        "repair: rebuilding full MST from record set"
    );

    let outcome = state
        .block_store
        .repair_structure(&entries, data_root)
        .await
        .map_err(|e| {
            error!("repair: structural repair failed: {}", e);
            ApiError::InternalError(Some("Structural repair failed".into()))
        })?;

    if outcome.nodes_repaired > 0 {
        let leaf_present = futures::future::try_join_all(
            entries.iter().map(|(_, cid)| state.block_store.has(cid)),
        )
        .await
        .map_err(|e| {
            error!("repair: leaf presence check failed: {e}");
            ApiError::InternalError(None)
        })?;
        let missing: Vec<Cid> = entries
            .iter()
            .zip(leaf_present)
            .filter_map(|((_, cid), present)| (!present).then_some(*cid))
            .collect();
        if !missing.is_empty() {
            error!(
                user_id = %user_id,
                missing = missing.len(),
                sample = ?missing.iter().take(5).map(|c| c.to_string()).collect::<Vec<_>>(),
                "repair: unrecoverable leaf data loss after structural repair"
            );
            return Err(ApiError::InternalError(Some(format!(
                "unrecoverable leaf data loss: {} record block(s) missing after structural repair",
                missing.len()
            ))));
        }
    }

    let walk = collect_current_repo_blocks(&state.block_store, &current_root_cid)
        .await
        .map_err(|e| {
            error!("repair: re-walk for user_blocks backfill failed: {}", e);
            ApiError::InternalError(None)
        })?;

    let recorded = state
        .repos
        .repo
        .get_user_block_cids_since_rev(user_id, None)
        .await
        .map_err(|e| {
            error!("repair: reading recorded user_blocks set failed: {}", e);
            ApiError::InternalError(None)
        })?;
    let reachable: HashSet<&[u8]> = walk.block_cids.iter().map(Vec::as_slice).collect();
    let stale: Vec<Vec<u8>> = match walk.is_complete() {
        true => recorded
            .into_iter()
            .filter(|cid| !reachable.contains(cid.as_slice()))
            .collect(),
        false => {
            error!(
                user_id = %user_id,
                unreadable = walk.unreadable,
                "repair: repo walk couldn't read every block, so its complement isn't the \
                 unreachable set. Backfilling without pruning."
            );
            Vec::new()
        }
    };

    state
        .repos
        .repo
        .insert_user_blocks(user_id, &walk.block_cids, &repo_rev)
        .await
        .map_err(|e| {
            error!("repair: user_blocks backfill failed: {}", e);
            ApiError::InternalError(None)
        })?;
    if !stale.is_empty() {
        state
            .repos
            .repo
            .delete_user_blocks(user_id, &stale)
            .await
            .map_err(|e| {
                error!("repair: pruning unreachable user_blocks rows failed: {}", e);
                ApiError::InternalError(None)
            })?;
    }
    warn!(
        user_id = %user_id,
        blocks = walk.block_cids.len(),
        pruned = stale.len(),
        "repair: rewrote user_blocks from current DAG"
    );

    Ok(outcome)
}

pub async fn with_repair_retry<T, F, Fut>(
    state: &AppState,
    user_id: Uuid,
    mut attempt: F,
) -> Result<T, ApiError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ApiError>>,
{
    match attempt().await {
        Err(e) if e.is_repo_corruption() => {
            warn!(
                "structural MST damage during repo write for user {user_id}, repairing and retrying"
            );
            match repair_repo_structure(state, user_id).await {
                Ok(outcome) if outcome.nodes_repaired > 0 => attempt().await,
                Ok(_) => {
                    warn!(
                        user_id = %user_id,
                        "structural repair rewrote no nodes; damage is not in the MST structure, returning original error without retry"
                    );
                    Err(e)
                }
                Err(repair_err) => {
                    error!(user_id = %user_id, "structural repair failed: {repair_err:?}");
                    Err(e)
                }
            }
        }
        other => other,
    }
}

const REPAIR_COOLDOWN: Duration = Duration::from_secs(60);
const REPAIR_NOOP_COOLDOWN: Duration = Duration::from_secs(600);

struct RepairSlot {
    in_flight: bool,
    next_allowed: Instant,
}

struct RepairGuard {
    slots: parking_lot::Mutex<HashMap<Uuid, RepairSlot>>,
}

impl RepairGuard {
    fn try_claim(&self, user_id: Uuid, now: Instant) -> bool {
        let mut slots = self.slots.lock();
        let slot = slots.entry(user_id).or_insert(RepairSlot {
            in_flight: false,
            next_allowed: now,
        });
        if slot.in_flight || now < slot.next_allowed {
            return false;
        }
        slot.in_flight = true;
        true
    }

    fn release(&self, user_id: Uuid, now: Instant, cooldown: Duration) {
        if let Some(slot) = self.slots.lock().get_mut(&user_id) {
            slot.in_flight = false;
            slot.next_allowed = now + cooldown;
        }
    }
}

static REPAIR_GUARD: LazyLock<RepairGuard> = LazyLock::new(|| RepairGuard {
    slots: parking_lot::Mutex::new(HashMap::new()),
});

struct RepairLease {
    user_id: Uuid,
    cooldown: Duration,
}

impl Drop for RepairLease {
    fn drop(&mut self) {
        REPAIR_GUARD.release(self.user_id, Instant::now(), self.cooldown);
    }
}

pub fn schedule_repo_repair(state: &AppState, user_id: Uuid) {
    if !REPAIR_GUARD.try_claim(user_id, Instant::now()) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let mut lease = RepairLease {
            user_id,
            cooldown: REPAIR_COOLDOWN,
        };
        match repair_repo_structure(&state, user_id).await {
            Ok(outcome) => {
                if outcome.nodes_repaired == 0 {
                    lease.cooldown = REPAIR_NOOP_COOLDOWN;
                }
                warn!(
                    user_id = %user_id,
                    nodes_repaired = outcome.nodes_repaired,
                    nodes_total = outcome.nodes_total,
                    "background MST repair complete"
                );
            }
            Err(e) => error!(user_id = %user_id, "background MST repair failed: {e:?}"),
        }
    });
}

async fn leaves_referenced_elsewhere(
    state: &AppState,
    user_id: Uuid,
    dropped_leaves: &BTreeSet<Cid>,
    ops: &[RecordOp],
) -> BTreeSet<Cid> {
    if dropped_leaves.is_empty() {
        return BTreeSet::new();
    }
    let by_link: BTreeMap<crate::types::CidLink, Cid> = dropped_leaves
        .iter()
        .map(|cid| (crate::types::CidLink::from_cid(cid), *cid))
        .collect();
    let cids: Vec<crate::types::CidLink> = by_link.keys().cloned().collect();
    // Because the commit only runs later on, records table still shows
    // this write's pre-write state at this point
    // so excluding the keys that this write touches is the thing that
    // keeps a deleted record from counting as a reference to its own block.
    let touched: Vec<(&Nsid, &Rkey)> = ops.iter().map(RecordOp::collection_rkey).collect();
    // The two failure directions aren't symmetric at all
    // because a user_blocks row for a block that's already gone is only noise
    // that the scheduled repair clears...
    // While a *missing* row for a block that's still reachable
    // makes `getRepo` with a since-cursor give an incomplete tree
    // and thus any doubt at all about the lookup ought to mean keeping every row.
    let keep_everything = |reason: &str| {
        error!(
            user_id = %user_id,
            "{reason}. Keeping the user_blocks row for every record block this write removed. \
             Their refcounts still drop, so a row may remain after its block is gone until the \
             scheduled structural repair rewrites the set."
        );
        schedule_repo_repair(state, user_id);
        dropped_leaves.clone()
    };
    match state
        .repos
        .repo
        .referenced_record_cids(user_id, &cids, &touched)
        .await
    {
        Ok(referenced) => referenced
            .iter()
            .map(|link| by_link.get(link).copied())
            .collect::<Option<BTreeSet<Cid>>>()
            .unwrap_or_else(|| {
                keep_everything("record cid reference lookup returned a cid that wasn't queried")
            }),
        Err(e) => keep_everything(&format!("record cid reference lookup failed: {e:?}")),
    }
}

pub async fn reachable_tree_cids<S: BlockStore + Sync + 'static>(
    mst: &Mst<S>,
) -> Result<BTreeSet<Cid>, jacquard_repo::error::RepoError> {
    let nodes = mst.collect_node_cids().await?;
    let leaves = mst.leaves().await?;
    Ok(nodes
        .into_iter()
        .chain(leaves.into_iter().map(|(_, cid)| cid))
        .collect())
}

type ProofNode = (Option<Cid>, Vec<(Vec<u8>, Option<Cid>)>);

fn scan_covering_proof<'a>(
    store: &'a TrackingBlockStore,
    cid: Cid,
    key: &'a [u8],
    proof: &'a mut BTreeMap<Cid, Bytes>,
    decoded: &'a mut HashMap<Cid, ProofNode>,
) -> futures::future::BoxFuture<'a, Result<(), ApiError>> {
    Box::pin(async move {
        if let std::collections::hash_map::Entry::Vacant(slot) = decoded.entry(cid) {
            let bytes = store
                .get(&cid)
                .await
                .map_err(|e| ApiError::from_mst_error("read MST node for firehose proof", &e))?
                .ok_or_else(|| {
                    warn!(cid = %cid, "MST node missing during firehose proof scan");
                    ApiError::RepoCorruption
                })?;
            let node: NodeData = serde_ipld_dagcbor::from_slice(&bytes).map_err(|e| {
                error!("decode MST node for firehose proof: {e}");
                ApiError::InternalError(None)
            })?;
            let entries = node
                .entries
                .into_iter()
                .scan(Vec::<u8>::new(), |prev, e| {
                    prev.truncate(usize::from(e.prefix_len));
                    prev.extend_from_slice(&e.key_suffix);
                    Some((prev.clone(), e.tree))
                })
                .collect();
            proof.insert(cid, bytes);
            slot.insert((node.left, entries));
        }
        let (left, entries) = &decoded[&cid];
        let pos = entries.partition_point(|(k, _)| k.as_slice() < key);
        let left_child = if pos == 0 { *left } else { entries[pos - 1].1 };
        let right_child = entries
            .get(pos)
            .filter(|(k, _)| k.as_slice() == key)
            .and_then(|(_, t)| *t);
        if let Some(c) = left_child {
            scan_covering_proof(store, c, key, proof, decoded).await?;
        }
        if let Some(c) = right_child {
            scan_covering_proof(store, c, key, proof, decoded).await?;
        }
        Ok(())
    })
}

async fn collect_covering_proof(
    store: &TrackingBlockStore,
    root: MstRootCid,
    ops: &[RecordOp],
) -> Result<BTreeMap<Cid, Bytes>, ApiError> {
    use futures::TryStreamExt as _;
    let mut proof = BTreeMap::new();
    let mut decoded = HashMap::new();
    if ops.is_empty() {
        let cid = root.into_cid();
        let bytes = store
            .get(&cid)
            .await
            .map_err(|e| ApiError::from_mst_error("read MST root for firehose proof", &e))?
            .ok_or(ApiError::RepoCorruption)?;
        proof.insert(cid, bytes);
        return Ok(proof);
    }
    futures::stream::iter(ops.iter().map(Ok::<_, ApiError>))
        .try_fold((&mut proof, &mut decoded), |(p, d), op| async move {
            let (c, r) = op.collection_rkey();
            let key = format!("{c}/{r}");
            scan_covering_proof(store, root.into_cid(), key.as_bytes(), p, d).await?;
            Ok((p, d))
        })
        .await?;
    Ok(proof)
}

pub async fn finalize_repo_write(
    state: &AppState,
    ctx: RepoWriteContext,
    mst: Mst<TrackingBlockStore>,
    params: FinalizeParams<'_>,
) -> Result<CommitResult, ApiError> {
    let ops = collapse_record_ops(params.ops);

    let new_mst_root = mst
        .persist()
        .await
        .map_err(|e| ApiError::from_mst_error("MST persist", &e))
        .and_then(|cid| {
            MstRootCid::try_new(cid)
                .map_err(|_| ApiError::InternalError(Some("Invalid MST root CID".into())))
        })?;

    let written_bytes = ctx.tracking_store.take_written_blocks();
    let relevant = collect_covering_proof(&ctx.tracking_store, new_mst_root, &ops).await?;

    let diff_store = Arc::new(ctx.tracking_store.clone());
    let original_settled = Mst::load(diff_store.clone(), ctx.parent.data_cid().into_cid(), None);
    let new_settled = Mst::load(diff_store, new_mst_root.into_cid(), None);

    let replaced_refs: Vec<Cid> = ops.iter().filter_map(RecordOp::replaced_cid).collect();

    let (new_tree_cids, new_mst_bytes, dropped) = match original_settled.diff(&new_settled).await {
        Ok(diff) => {
            // The moment that a leaf CID leaves its old position (leaves, get it)
            // the diff will report it as removed
            // even where the new tree goes on using that same block somewhere else
            // so filtering the removed leaves against `live` will stop this write
            // from dropping a block the new tree still needs.
            // The diffing minuses the unchanged nodes from `removed_mst_blocks` itself
            // and the same filter only covers a node which matches the new root.
            let live: BTreeSet<Cid> = diff
                .new_mst_blocks
                .keys()
                .copied()
                .chain(diff.new_leaf_cids.iter().copied())
                .chain(std::iter::once(new_mst_root.into_cid()))
                .collect();
            let dropped_leaves: BTreeSet<Cid> = diff
                .removed_cids
                .iter()
                .copied()
                .filter(|cid| !live.contains(cid))
                .collect();
            let still_referenced =
                leaves_referenced_elsewhere(state, params.user_id, &dropped_leaves, &ops).await;
            let removed_mst_blocks: Vec<Cid> = diff
                .removed_mst_blocks
                .iter()
                .copied()
                .filter(|cid| !live.contains(cid))
                .collect();

            // These sets have distinct purposes:
            // - `unreachable` deletes user_blocks rows
            //   and so has to leave out any block another record still references
            // - `decrements` drops one refcount for every ref this write released
            //   including the replaced record CIDs that other records
            //   continue on referencing
            //
            // Neither set includes the previous data root
            // since the diff reports subtree nodes and never a root of its own.
            // So that block keeps its refcount and its user_blocks row
            // until the leaked-refcount sweep reclaims it.
            let dropped = DroppedBlocks {
                unreachable: std::iter::once(ctx.parent.cid().into_cid())
                    .chain(removed_mst_blocks.iter().copied())
                    .chain(
                        dropped_leaves
                            .iter()
                            .copied()
                            .filter(|cid| !still_referenced.contains(cid)),
                    )
                    .collect(),
                decrements: std::iter::once(ctx.parent.cid().into_cid())
                    .chain(removed_mst_blocks)
                    .chain(replaced_refs)
                    .collect(),
            };
            (live.into_iter().collect(), diff.new_mst_blocks, dropped)
        }
        Err(e) => {
            error!(
                user_id = %params.user_id,
                "MST diff failed during finalize_repo_write: {e}. Walking the new MST instead \
                 and scheduling a structural repair."
            );
            schedule_repo_repair(state, params.user_id);
            let dropped = DroppedBlocks {
                unreachable: vec![ctx.parent.cid().into_cid()],
                decrements: std::iter::once(ctx.parent.cid().into_cid())
                    .chain(replaced_refs)
                    .collect(),
            };
            match reachable_tree_cids(&new_settled).await {
                Ok(cids) => (cids.into_iter().collect(), BTreeMap::new(), dropped),
                Err(walk_err) => {
                    error!(
                        "MST walk after diff failure also failed: {walk_err}. \
                         Recording only blocks this write observed and the commit CID. \
                         user_blocks stays incomplete until a structural repair rewrites the tree."
                    );
                    (
                        written_bytes
                            .keys()
                            .copied()
                            .chain(
                                ops.iter()
                                    .filter_map(|op| op.record_cid().map(RecordCid::into_cid)),
                            )
                            .collect(),
                        BTreeMap::new(),
                        dropped,
                    )
                }
            }
        }
    };

    // Under jacquard-repo 0.9 that tranquil pins for now,
    // `Mst::persist` skips any subtree that's already in store
    // so `written_bytes` under-reports the new node set
    // and `new_mst_blocks` is full
    // where each of these blocks still needs a `put` to take a refcount
    // even though its bytes are already on disk.
    let recovered: Vec<(Cid, Bytes)> = new_mst_bytes
        .iter()
        .filter(|(cid, _)| !written_bytes.contains_key(*cid))
        .map(|(cid, bytes)| (*cid, bytes.clone()))
        .collect();
    if !recovered.is_empty() {
        ctx.tracking_store.put_many(recovered).await.map_err(|e| {
            error!("failed to reference MST blocks recovered from the diff: {e}");
            ApiError::InternalError(None)
        })?;
    }

    let mut mst_blocks = written_bytes;
    mst_blocks.extend(relevant);
    mst_blocks.extend(new_mst_bytes);

    let result = commit_and_log(
        state,
        CommitParams {
            did: params.did,
            user_id: params.user_id,
            parent: ctx.parent,
            tracking_store: ctx.tracking_store,
            new_mst_root,
            ops,
            mst_blocks,
            new_tree_cids,
            dropped,
        },
    )
    .await?;

    if let Some(controller_did) = params.controller_did
        && let Some(detail) = params.delegation_detail
        && let Err(e) = state
            .repos
            .delegation
            .log_delegation_action(
                params.did,
                controller_did,
                Some(controller_did),
                tranquil_db_traits::DelegationActionType::RepoWrite,
                Some(detail),
                None,
                None,
            )
            .await
    {
        tracing::warn!("Failed to log delegation audit: {:?}", e);
    }

    Ok(result)
}

pub fn create_signed_commit(
    did: &Did,
    data: MstRootCid,
    rev: &crate::types::NextRev,
    prev: Option<CommitCid>,
    signing_key: &SigningKey,
) -> Result<(Vec<u8>, Bytes), CommitError> {
    let did = jacquard_common::types::string::Did::new(did.as_str())
        .map_err(|e| CommitError::InvalidDid(format!("{:?}", e)))?;
    let unsigned = Commit::new_unsigned(
        did,
        data.into_cid(),
        rev.to_jacquard(),
        prev.map(CommitCid::into_cid),
    );
    let signed = unsigned
        .sign(signing_key)
        .map_err(|e| CommitError::SigningFailed(format!("{:?}", e)))?;
    let sig_bytes = signed.sig().clone();
    let signed_bytes = signed
        .to_cbor()
        .map_err(|e| CommitError::SerializationFailed(e.to_string()))?;
    Ok((signed_bytes, sig_bytes))
}

pub enum RecordOp {
    Create {
        collection: Nsid,
        rkey: Rkey,
        record: EncodedRecord,
    },
    Update {
        collection: Nsid,
        rkey: Rkey,
        record: EncodedRecord,
        prev: RecordCid,
    },
    Delete {
        collection: Nsid,
        rkey: Rkey,
        prev: RecordCid,
    },
}

impl RecordOp {
    pub fn replaced_cid(&self) -> Option<Cid> {
        match self {
            Self::Create { .. } => None,
            Self::Update { prev, .. } | Self::Delete { prev, .. } => Some(*prev.as_cid()),
        }
    }

    pub fn record_cid(&self) -> Option<RecordCid> {
        match self {
            Self::Create { record, .. } | Self::Update { record, .. } => Some(record.cid()),
            Self::Delete { .. } => None,
        }
    }

    pub fn encoded_record(&self) -> Option<&EncodedRecord> {
        match self {
            Self::Create { record, .. } | Self::Update { record, .. } => Some(record),
            Self::Delete { .. } => None,
        }
    }

    pub fn collection_rkey(&self) -> (&Nsid, &Rkey) {
        match self {
            Self::Create {
                collection, rkey, ..
            }
            | Self::Update {
                collection, rkey, ..
            }
            | Self::Delete {
                collection, rkey, ..
            } => (collection, rkey),
        }
    }

    fn into_parts(self) -> (Nsid, Rkey, Option<RecordCid>, Option<EncodedRecord>) {
        match self {
            Self::Create {
                collection,
                rkey,
                record,
            } => (collection, rkey, None, Some(record)),
            Self::Update {
                collection,
                rkey,
                record,
                prev,
            } => (collection, rkey, Some(prev), Some(record)),
            Self::Delete {
                collection,
                rkey,
                prev,
            } => (collection, rkey, Some(prev), None),
        }
    }
}

fn collapse_record_ops(ops: Vec<RecordOp>) -> Vec<RecordOp> {
    type Slot = (Option<RecordCid>, Option<EncodedRecord>);
    let (order, mut table) = ops.into_iter().fold(
        (Vec::new(), HashMap::<(Nsid, Rkey), Slot>::new()),
        |(mut order, mut table), op| {
            let (c, r, prev, rec) = op.into_parts();
            let key = (c, r);
            let initial_prev = match table.remove(&key) {
                Some((first_prev, _)) => first_prev,
                None => {
                    order.push(key.clone());
                    prev
                }
            };
            table.insert(key, (initial_prev, rec));
            (order, table)
        },
    );
    order
        .into_iter()
        .filter_map(|key| {
            let (prev, rec) = table.remove(&key)?;
            let (collection, rkey) = key;
            match (prev, rec) {
                (None, None) => None,
                (None, Some(record)) => Some(RecordOp::Create {
                    collection,
                    rkey,
                    record,
                }),
                (Some(prev), None) => Some(RecordOp::Delete {
                    collection,
                    rkey,
                    prev,
                }),
                (Some(prev), Some(record)) => (record.cid() != prev).then_some(RecordOp::Update {
                    collection,
                    rkey,
                    record,
                    prev,
                }),
            }
        })
        .collect()
}

pub struct CommitResult {
    pub commit_cid: CommitCid,
    pub rev: crate::types::Tid,
}

pub struct DroppedBlocks {
    pub unreachable: Vec<Cid>,
    pub decrements: Vec<Cid>,
}

pub struct CommitParams<'a> {
    pub did: &'a Did,
    pub user_id: Uuid,
    pub parent: ParentCommit,
    pub tracking_store: TrackingBlockStore,
    pub new_mst_root: MstRootCid,
    pub ops: Vec<RecordOp>,
    pub mst_blocks: std::collections::HashMap<Cid, Bytes>,
    pub new_tree_cids: Vec<Cid>,
    pub dropped: DroppedBlocks,
}

// The total size of a commit's records can't be larger than 2MB or the relay will reject or drop it.
// https://atproto.com/specs/sync#commit-events
const MAX_COMMIT_BLOCK_BYTES: usize = 2_000_000;
const MAX_COMMIT_OPS: usize = 200;

mod validated_blocks {
    use super::{
        AtUri, Backlink, BacklinkPath, CommitError, MAX_COMMIT_BLOCK_BYTES, MAX_COMMIT_OPS,
        ParentCommit, RecordOp, extract_backlink_targets,
    };
    use crate::api::error::ApiError;
    use crate::cid_types::{CommitCid, RecordCid};
    use bytes::Bytes;
    use cid::Cid;
    use jacquard_repo::mst::util::compute_cid;
    use std::collections::HashMap;
    use tranquil_db_traits::EventBlockInline;

    // There is no hard limit on record sizes when creating records, just a recommendation to stay under
    // 1MiB, however the Sync spec limits commit blocks to not be larger than 1MB. Anecdotally, creating a
    // 10MiB record causes the relays to choke on the commit event with pretty bad outcomes.
    //
    // > A reasonable maximum record size limit (MAX_CBOR_RECORD_SIZE) is 1 MiByte (1 mebibyte, or 1,048,576 bytes).
    // https://atproto.com/guides/data-validation#recommended-data-limits
    //
    // > individual record blocks within the blocks field have a hard limit of one million bytes
    // https://atproto.com/specs/sync#commit-events
    pub const MAX_CBOR_RECORD_SIZE: usize = 1_000_000;

    #[derive(Debug)]
    pub enum EncodeRecordError {
        SerializationFailed(String),
        TooLarge { size: usize, max: usize },
        CidComputationFailed(String),
    }

    impl From<EncodeRecordError> for ApiError {
        fn from(err: EncodeRecordError) -> Self {
            match err {
                EncodeRecordError::SerializationFailed(_) => {
                    Self::InvalidRecord("Failed to serialize record".into())
                }
                EncodeRecordError::TooLarge { size, max } => Self::InvalidRecord(format!(
                    "Record is {size} bytes; maximum size is {max} bytes"
                )),
                EncodeRecordError::CidComputationFailed(_) => {
                    Self::InternalError(Some("Failed to compute record CID".into()))
                }
            }
        }
    }

    impl From<EncodeRecordError> for CommitError {
        fn from(err: EncodeRecordError) -> Self {
            match err {
                EncodeRecordError::SerializationFailed(msg) => Self::RecordSerializationFailed(msg),
                EncodeRecordError::TooLarge { size, max } => Self::RecordSerializationFailed(
                    format!("Record is {size} bytes; maximum size is {max} bytes"),
                ),
                EncodeRecordError::CidComputationFailed(msg) => Self::BlockStoreFailed(msg),
            }
        }
    }

    #[derive(Debug, Clone)]
    pub struct EncodedRecord {
        cid: RecordCid,
        block: Bytes,
        blob_cids: Vec<crate::types::CidLink>,
        backlink_targets: Vec<(BacklinkPath, String)>,
    }

    impl EncodedRecord {
        pub fn encode(value: &serde_json::Value) -> Result<Self, EncodeRecordError> {
            let record_ipld = crate::util::json_to_ipld(value);
            let block = serde_ipld_dagcbor::to_vec(&record_ipld)
                .map_err(|e| EncodeRecordError::SerializationFailed(e.to_string()))?;
            if block.len() > MAX_CBOR_RECORD_SIZE {
                return Err(EncodeRecordError::TooLarge {
                    size: block.len(),
                    max: MAX_CBOR_RECORD_SIZE,
                });
            }
            let cid = compute_cid(&block)
                .map_err(|e| EncodeRecordError::CidComputationFailed(e.to_string()))
                .and_then(|c| {
                    RecordCid::try_dag_cbor(c)
                        .map_err(|e| EncodeRecordError::CidComputationFailed(e.to_string()))
                })?;
            let blob_cids = crate::sync::import::find_blob_refs_ipld(&record_ipld)
                .into_iter()
                .map(|b| b.cid)
                .collect();
            let backlink_targets = extract_backlink_targets(value);
            Ok(Self {
                cid,
                block: block.into(),
                blob_cids,
                backlink_targets,
            })
        }

        pub fn cid(&self) -> RecordCid {
            self.cid
        }

        pub fn block(&self) -> &Bytes {
            &self.block
        }

        pub fn blob_cids(&self) -> &[crate::types::CidLink] {
            &self.blob_cids
        }

        pub fn backlinks(&self, uri: &AtUri) -> Vec<Backlink> {
            self.backlink_targets
                .iter()
                .map(|(path, link_to)| Backlink {
                    uri: uri.clone(),
                    path: *path,
                    link_to: link_to.clone(),
                })
                .collect()
        }
    }

    pub struct CommitCarBlocks {
        blocks: HashMap<Cid, Bytes>,
    }

    impl CommitCarBlocks {
        pub fn assemble(
            root_cid: CommitCid,
            commit_block: Bytes,
            parent: Option<&ParentCommit>,
            mut blocks: HashMap<Cid, Bytes>,
            ops: &[RecordOp],
        ) -> Result<Self, CommitError> {
            if ops.len() > MAX_COMMIT_OPS {
                return Err(CommitError::TooManyOps(ops.len()));
            }
            blocks.extend(
                ops.iter()
                    .filter_map(RecordOp::encoded_record)
                    .map(|rec| (rec.cid().into_cid(), rec.block().clone())),
            );
            blocks.insert(root_cid.into_cid(), commit_block);

            let size = commit_car_encoded_size(root_cid.as_cid(), &blocks)?;
            if size > MAX_COMMIT_BLOCK_BYTES {
                return Err(CommitError::CommitTooLarge(size));
            }

            if let Some(parent) = parent {
                blocks
                    .entry(parent.cid().into_cid())
                    .or_insert_with(|| parent.block().clone());
            }

            Ok(Self { blocks })
        }

        pub fn into_inline_blocks(self) -> Vec<EventBlockInline> {
            self.blocks
                .into_iter()
                .map(|(cid, data)| EventBlockInline {
                    cid_bytes: cid.to_bytes(),
                    data: data.to_vec(),
                })
                .collect()
        }
    }

    fn varint_len(value: usize) -> usize {
        if value == 0 {
            1
        } else {
            ((usize::BITS - value.leading_zeros()) as usize).div_ceil(7)
        }
    }

    pub(super) fn car_block_encoded_len(cid: &Cid, payload_len: usize) -> usize {
        let section_len = cid.to_bytes().len().saturating_add(payload_len);
        varint_len(section_len).saturating_add(section_len)
    }

    pub(super) fn commit_car_encoded_size(
        root_cid: &Cid,
        blocks: &HashMap<Cid, Bytes>,
    ) -> Result<usize, CommitError> {
        let header_len = crate::sync::car::encode_car_header(root_cid)
            .map(|h| h.len())
            .map_err(|e| CommitError::SerializationFailed(e.to_string()))?;
        let blocks_len = blocks
            .iter()
            .map(|(cid, data)| car_block_encoded_len(cid, data.len()))
            .fold(0usize, usize::saturating_add);
        Ok(header_len.saturating_add(blocks_len))
    }
}

pub use validated_blocks::{
    CommitCarBlocks, EncodeRecordError, EncodedRecord, MAX_CBOR_RECORD_SIZE,
};

pub async fn commit_and_log(
    state: &AppState,
    params: CommitParams<'_>,
) -> Result<CommitResult, CommitError> {
    use tranquil_db_traits::{
        ApplyCommitError, ApplyCommitInput, CommitEventData, RecordDelete, RecordUpsert,
        RepoEventType,
    };

    let CommitParams {
        did,
        user_id,
        parent,
        tracking_store,
        new_mst_root,
        ops,
        mst_blocks,
        new_tree_cids,
        dropped,
    } = params;
    let key_row = state
        .repos
        .user
        .get_user_key_by_id(user_id)
        .await
        .map_err(|e| CommitError::DatabaseError(format!("Failed to fetch signing key: {}", e)))?
        .ok_or(CommitError::KeyNotFound)?;
    let key_bytes = crate::config::decrypt_key(&key_row.key_bytes, key_row.encryption_version)
        .map_err(|e| CommitError::KeyDecryptionFailed(e.to_string()))?;
    let signing_key =
        SigningKey::from_slice(&key_bytes).map_err(|e| CommitError::InvalidKey(e.to_string()))?;
    let next_rev = parent.next_rev()?;
    let (signed_commit, _sig) = create_signed_commit(
        did,
        new_mst_root,
        &next_rev,
        Some(parent.cid()),
        &signing_key,
    )?;
    let repo_rev = next_rev.into_tid();
    let new_root_cid = compute_cid(&signed_commit)
        .map_err(|e| CommitError::BlockStoreFailed(e.to_string()))
        .and_then(|c| CommitCid::try_new(c).map_err(|e| CommitError::InvalidCid(e.to_string())))?;

    let commit_block = Bytes::from(signed_commit);
    let car_blocks = CommitCarBlocks::assemble(
        new_root_cid,
        commit_block.clone(),
        Some(&parent),
        mst_blocks,
        &ops,
    )?;

    let extra_puts = ops
        .iter()
        .filter_map(RecordOp::encoded_record)
        .map(|rec| (rec.cid().into_cid(), rec.block().clone()))
        .chain(std::iter::once((new_root_cid.into_cid(), commit_block)));
    let flushed_cids = tracking_store.flush_with(extra_puts).await.map_err(|e| {
        CommitError::BlockStoreFailed(format!("failed to write commit blocks: {e}"))
    })?;

    let all_block_cids: Vec<Vec<u8>> = new_tree_cids
        .iter()
        .chain(std::iter::once(new_root_cid.as_cid()))
        .map(|c| c.to_bytes())
        .collect();

    let obsolete_bytes: Vec<Vec<u8>> = dropped.unreachable.iter().map(|c| c.to_bytes()).collect();

    let record_upserts: Vec<RecordUpsert> = ops
        .iter()
        .filter_map(|op| match op {
            RecordOp::Create {
                collection,
                rkey,
                record,
            }
            | RecordOp::Update {
                collection,
                rkey,
                record,
                ..
            } => Some(RecordUpsert {
                collection: collection.clone(),
                rkey: rkey.clone(),
                cid: record.cid().to_cid_link(),
                blob_cids: record.blob_cids().to_vec(),
            }),
            RecordOp::Delete { .. } => None,
        })
        .collect();

    let blobs: Vec<crate::types::CidLink> = record_upserts
        .iter()
        .flat_map(|u| u.blob_cids.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let _blob_guards = state.blob_locks.lock_all(blobs.iter().cloned()).await;

    let record_deletes: Vec<RecordDelete> = ops
        .iter()
        .filter_map(|op| match op {
            RecordOp::Delete {
                collection, rkey, ..
            } => Some(RecordDelete {
                collection: collection.clone(),
                rkey: rkey.clone(),
            }),
            _ => None,
        })
        .collect();

    let backlinks_to_add: Vec<Backlink> = ops
        .iter()
        .flat_map(|op| match op {
            RecordOp::Create {
                collection,
                rkey,
                record,
            }
            | RecordOp::Update {
                collection,
                rkey,
                record,
                ..
            } => record.backlinks(&AtUri::from_parts(did, collection, rkey)),
            RecordOp::Delete { .. } => Vec::new(),
        })
        .collect();

    let backlinks_to_remove: Vec<AtUri> = ops
        .iter()
        .filter_map(|op| match op {
            RecordOp::Update {
                collection, rkey, ..
            }
            | RecordOp::Delete {
                collection, rkey, ..
            } => Some(AtUri::from_parts(did, collection, rkey)),
            RecordOp::Create { .. } => None,
        })
        .collect();

    let ops_json: Vec<serde_json::Value> = ops
        .iter()
        .map(|op| match op {
            RecordOp::Create {
                collection,
                rkey,
                record,
            } => json!({
                "action": "create",
                "path": format!("{}/{}", collection, rkey),
                "cid": record.cid().to_string()
            }),
            RecordOp::Update {
                collection,
                rkey,
                record,
                prev,
            } => json!({
                "action": "update",
                "path": format!("{}/{}", collection, rkey),
                "cid": record.cid().to_string(),
                "prev": prev.to_string(),
            }),
            RecordOp::Delete {
                collection,
                rkey,
                prev,
            } => json!({
                "action": "delete",
                "path": format!("{}/{}", collection, rkey),
                "cid": null,
                "prev": prev.to_string(),
            }),
        })
        .collect();

    let inline_blocks = car_blocks.into_inline_blocks();

    let parent_cid_link = parent.cid().to_cid_link();
    let commit_event = CommitEventData {
        did: did.clone(),
        event_type: RepoEventType::Commit,
        commit_cid: Some(new_root_cid.to_cid_link()),
        prev_cid: Some(parent_cid_link.clone()),
        ops: Some(json!(ops_json)),
        blobs: Some(blobs),
        blocks: Some(inline_blocks),
        prev_data_cid: Some(parent.data_cid().to_cid_link()),
        rev: Some(repo_rev.clone()),
    };

    let input = ApplyCommitInput {
        user_id,
        did: did.clone(),
        expected_root_cid: Some(parent_cid_link),
        new_root_cid: new_root_cid.to_cid_link(),
        new_rev: repo_rev.clone(),
        new_block_cids: all_block_cids,
        obsolete_block_cids: obsolete_bytes,
        record_upserts,
        record_deletes,
        backlinks_to_add,
        backlinks_to_remove,
        commit_event,
    };

    if let Err(e) = state.repos.repo.apply_commit(input).await {
        if matches!(
            e,
            ApplyCommitError::RepoNotFound
                | ApplyCommitError::ConcurrentModification
                | ApplyCommitError::BlobNotFound(_)
        ) && !flushed_cids.is_empty()
            && let Err(dec_err) = state.block_store.decrement_refs(&flushed_cids).await
        {
            error!(error = %dec_err, %user_id, "failed to roll back block refcounts");
        }
        return Err(match e {
            ApplyCommitError::RepoNotFound => CommitError::RepoNotFound,
            ApplyCommitError::ConcurrentModification => CommitError::ConcurrentModification,
            ApplyCommitError::BlobNotFound(cid) => CommitError::BlobNotFound(cid),
            ApplyCommitError::Database(msg) => CommitError::DatabaseError(msg),
        });
    }

    let apply_result = (|| {
        let bs = state.block_store.clone();
        let decrements = dropped.decrements.clone();
        async move { bs.decrement_refs(&decrements).await }
    })
    .retry(
        ExponentialBuilder::default()
            .with_min_delay(std::time::Duration::from_millis(50))
            .with_max_delay(std::time::Duration::from_secs(2))
            .with_max_times(5),
    )
    .await;

    if let Err(e) = apply_result {
        let leaked: Vec<String> = dropped.decrements.iter().map(Cid::to_string).collect();
        tracing::error!(
            error = %e,
            user_id = %user_id,
            new_root = %new_root_cid,
            leaked_cids = ?leaked,
            "blockstore decrement_refs failed after metastore commit succeeded \
             and exhausted retries; blocks may leak refcounts"
        );
    }

    Ok(CommitResult {
        commit_cid: new_root_cid,
        rev: repo_rev,
    })
}

pub async fn create_record_internal(
    state: &AppState,
    did: &Did,
    collection: &Nsid,
    rkey: &Rkey,
    record: &serde_json::Value,
) -> Result<(String, CommitCid), CommitError> {
    let user_id: Uuid = state
        .repos
        .user
        .get_id_by_did(did)
        .await
        .map_err(|e| CommitError::DatabaseError(e.to_string()))?
        .ok_or(CommitError::UserNotFound)?;

    let to_commit_err = |e: ApiError| CommitError::DatabaseError(format!("{:?}", e));

    let (ctx, mst) = begin_repo_write(state, user_id, None)
        .await
        .map_err(to_commit_err)?;

    let key = format!("{}/{}", collection, rkey);
    if mst
        .get(&key)
        .await
        .map_err(|e| CommitError::MstOperationFailed(e.to_string()))?
        .is_some()
    {
        return Err(CommitError::RecordAlreadyExists(key));
    }

    let encoded = EncodedRecord::encode(record)?;
    let new_mst = mst
        .add(&key, encoded.cid().into_cid())
        .await
        .map_err(|e| CommitError::MstOperationFailed(e.to_string()))?;

    let op = RecordOp::Create {
        collection: collection.clone(),
        rkey: rkey.clone(),
        record: encoded,
    };

    let result = finalize_repo_write(
        state,
        ctx,
        new_mst,
        FinalizeParams {
            did,
            user_id,
            controller_did: None,
            delegation_detail: None,
            ops: vec![op],
        },
    )
    .await
    .map_err(to_commit_err)?;

    let uri = format!("at://{}/{}/{}", did, collection, rkey);
    Ok((uri, result.commit_cid))
}

pub async fn sequence_identity_event(
    state: &AppState,
    did: &Did,
    handle: Option<&Handle>,
) -> Result<(), CommitError> {
    state
        .repos
        .repo
        .insert_identity_event(did, handle)
        .await
        .map_err(|e| CommitError::DatabaseError(format!("identity event: {}", e)))
}
pub async fn sequence_account_event(
    state: &AppState,
    did: &Did,
    status: tranquil_db_traits::AccountStatus,
) -> Result<(), CommitError> {
    state
        .repos
        .repo
        .insert_account_event(did, status)
        .await
        .map_err(|e| CommitError::DatabaseError(format!("account event: {}", e)))
}
pub async fn sequence_sync_event(
    state: &AppState,
    did: &Did,
    commit_cid: &crate::types::CidLink,
    rev: Option<&crate::types::Tid>,
) -> Result<(), CommitError> {
    let commit_cid_parsed = commit_cid
        .to_cid()
        .ok_or_else(|| CommitError::InvalidCid(commit_cid.to_string()))?;
    let commit_bytes = state
        .block_store
        .get(&commit_cid_parsed)
        .await
        .map_err(|e| CommitError::BlockStoreFailed(format!("{:?}", e)))?
        .ok_or(CommitError::BlockStoreFailed(
            "Commit block not found for sync event".into(),
        ))?;
    state
        .repos
        .repo
        .insert_sync_event(did, commit_cid, rev, &commit_bytes)
        .await
        .map_err(|e| CommitError::DatabaseError(format!("sync event: {}", e)))
}

pub async fn sequence_genesis_commit(
    state: &AppState,
    did: &Did,
    commit_cid: CommitCid,
    mst_root_cid: MstRootCid,
    rev: &crate::types::Tid,
) -> Result<(), CommitError> {
    let commit_cid_link = commit_cid.to_cid_link();
    let mst_root_cid_link = mst_root_cid.to_cid_link();
    let commit_bytes = state
        .block_store
        .get(commit_cid.as_cid())
        .await
        .map_err(|e| CommitError::BlockStoreFailed(format!("{:?}", e)))?
        .ok_or(CommitError::BlockStoreFailed(
            "Genesis commit block not found".into(),
        ))?;
    let mst_root_bytes = state
        .block_store
        .get(mst_root_cid.as_cid())
        .await
        .map_err(|e| CommitError::BlockStoreFailed(format!("{:?}", e)))?
        .ok_or(CommitError::BlockStoreFailed(
            "Genesis MST root block not found".into(),
        ))?;
    state
        .repos
        .repo
        .insert_genesis_commit_event(
            did,
            &commit_cid_link,
            &mst_root_cid_link,
            rev,
            &commit_bytes,
            &mst_root_bytes,
        )
        .await
        .map_err(|e| CommitError::DatabaseError(format!("genesis commit event: {}", e)))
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
#[derive(Default)]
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

        push_block_children(&block, &mut to_visit);
    }

    Ok(RepoWalk {
        block_cids,
        unreadable,
    })
}
pub(crate) fn push_block_children(block: &[u8], to_visit: &mut Vec<Cid>) {
    if let Ok(commit) = Commit::from_cbor(block) {
        to_visit.push(commit.data);
    } else if let Ok(Ipld::Map(obj)) = &serde_ipld_dagcbor::from_slice::<Ipld>(block) {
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

#[cfg(test)]
mod commit_size_tests {
    use super::validated_blocks::{car_block_encoded_len, commit_car_encoded_size};
    use super::*;
    use crate::sync::car::encode_car_header;

    #[test]
    fn enforces_combined_block_size_limit() {
        let root_data = Bytes::from_static(b"commit");
        let root_cid = CommitCid::try_new(compute_cid(&root_data).unwrap()).unwrap();
        let header_len = encode_car_header(root_cid.as_cid()).unwrap().len();
        let root_framed = car_block_encoded_len(root_cid.as_cid(), root_data.len());
        let first_payload = Bytes::from(vec![0u8; MAX_COMMIT_BLOCK_BYTES / 2]);
        let first_cid = compute_cid(&first_payload).unwrap();
        let first_framed = car_block_encoded_len(&first_cid, first_payload.len());

        let remaining = MAX_COMMIT_BLOCK_BYTES - header_len - root_framed - first_framed;
        let overhead = car_block_encoded_len(&first_cid, remaining) - remaining;
        let second_payload = Bytes::from(vec![1u8; remaining - overhead]);
        let second_cid = compute_cid(&second_payload).unwrap();

        let mst_blocks = HashMap::from([
            (first_cid, first_payload.clone()),
            (second_cid, second_payload.clone()),
        ]);

        assert!(
            CommitCarBlocks::assemble(root_cid, root_data.clone(), None, mst_blocks.clone(), &[])
                .is_ok()
        );

        let extra = Bytes::from_static(b"x");
        let extra_cid = compute_cid(&extra).unwrap();
        let mut oversized_mst = mst_blocks;
        oversized_mst.insert(extra_cid, extra);

        let expected = commit_car_encoded_size(
            root_cid.as_cid(),
            &oversized_mst
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .chain(std::iter::once((root_cid.into_cid(), root_data.clone())))
                .collect(),
        )
        .unwrap();

        let too_many: Vec<RecordOp> = (0..=MAX_COMMIT_OPS)
            .map(|i| RecordOp::Delete {
                collection: Nsid::new("com.test.record").unwrap(),
                rkey: Rkey::new(format!("r{i}")).unwrap(),
                prev: RecordCid::new(root_cid.into_cid()),
            })
            .collect();
        assert!(matches!(
            CommitCarBlocks::assemble(root_cid, root_data.clone(), None, HashMap::new(), &too_many),
            Err(CommitError::TooManyOps(n)) if n == MAX_COMMIT_OPS + 1
        ));

        assert!(matches!(
            CommitCarBlocks::assemble(root_cid, root_data, None, oversized_mst, &[]),
            Err(CommitError::CommitTooLarge(size)) if size == expected
        ));
    }
}

#[cfg(test)]
mod repair_guard_tests {
    use super::*;

    fn guard() -> RepairGuard {
        RepairGuard {
            slots: parking_lot::Mutex::new(HashMap::new()),
        }
    }

    #[test]
    fn claim_dedups_in_flight_then_respects_cooldown() {
        let g = guard();
        let user = Uuid::from_u128(1);
        let t0 = Instant::now();

        assert!(g.try_claim(user, t0), "first claim must succeed");
        assert!(
            !g.try_claim(user, t0),
            "second claim while a repair is in flight must be rejected"
        );

        g.release(user, t0, REPAIR_COOLDOWN);
        assert!(
            !g.try_claim(user, t0 + Duration::from_secs(1)),
            "claim within the cooldown window must be rejected"
        );
        assert!(
            g.try_claim(user, t0 + REPAIR_COOLDOWN + Duration::from_millis(1)),
            "claim after the cooldown window must succeed"
        );
    }

    #[test]
    fn distinct_users_do_not_block_each_other() {
        let g = guard();
        let t0 = Instant::now();
        assert!(g.try_claim(Uuid::from_u128(1), t0));
        assert!(g.try_claim(Uuid::from_u128(2), t0));
    }

    #[test]
    fn concurrent_claims_for_one_user_admit_exactly_one() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let g = Arc::new(guard());
        let user = Uuid::from_u128(42);
        let now = Instant::now();
        let winners = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Barrier::new(32));

        let handles: Vec<_> = (0..32)
            .map(|_| {
                let g = Arc::clone(&g);
                let winners = Arc::clone(&winners);
                let gate = Arc::clone(&gate);
                std::thread::spawn(move || {
                    gate.wait();
                    if g.try_claim(user, now) {
                        winners.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .for_each(|h| h.join().expect("worker thread panicked"));

        assert_eq!(
            winners.load(Ordering::Relaxed),
            1,
            "exactly one concurrent claim must win the dedup race"
        );
    }

    #[test]
    fn release_re_enables_claim_after_cooldown_for_recurring_corruption() {
        let g = guard();
        let user = Uuid::from_u128(7);
        let t0 = Instant::now();

        assert!(g.try_claim(user, t0));
        g.release(user, t0, REPAIR_COOLDOWN);
        let after_cooldown = t0 + REPAIR_COOLDOWN + Duration::from_millis(1);
        assert!(
            g.try_claim(user, after_cooldown),
            "a fresh corruption after the cooldown must be repairable again"
        );
        assert!(
            !g.try_claim(user, after_cooldown),
            "the re-claimed repair must again dedup while in flight"
        );
    }

    #[test]
    fn noop_repair_uses_longer_cooldown() {
        let g = guard();
        let user = Uuid::from_u128(9);
        let t0 = Instant::now();

        assert!(g.try_claim(user, t0));
        g.release(user, t0, REPAIR_NOOP_COOLDOWN);
        assert!(
            !g.try_claim(user, t0 + REPAIR_COOLDOWN + Duration::from_millis(1)),
            "after a no-op repair the standard cooldown must not re-admit a claim"
        );
        assert!(
            g.try_claim(user, t0 + REPAIR_NOOP_COOLDOWN + Duration::from_millis(1)),
            "after the longer no-op cooldown a fresh claim must be admitted"
        );
    }
}
