use super::validation::validate_record_with_status;
use super::validation_mode::{ValidationMode, deserialize_validation_mode};
use crate::record::write::{CommitInfo, ensure_record_type};
use axum::{Json, extract::State};
use jacquard_repo::mst::Mst;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::info;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::auth::{
    Active, Auth, WriteOpKind, require_not_migrated, require_verified_or_delegated,
    verify_batch_write_scopes,
};
use tranquil_pds::cid_types::RecordCid;
use tranquil_pds::repo::TrackingBlockStore;
use tranquil_pds::repo_ops::{
    CommitResult, EncodedRecord, FinalizeParams, RecordOp, begin_repo_write, finalize_repo_write,
    with_repair_retry,
};
use tranquil_pds::state::AppState;
use tranquil_pds::types::{AtIdentifier, AtUri, Did, Nsid, Rkey};
use tranquil_pds::validation::ValidationStatus;

const MAX_BATCH_WRITES: usize = 200;

struct WriteAccumulator {
    mst: Mst<TrackingBlockStore>,
    results: Vec<WriteResult>,
    ops: Vec<RecordOp>,
}

async fn process_single_write(
    write: &WriteOp,
    acc: WriteAccumulator,
    did: &Did,
    validate: ValidationMode,
) -> Result<WriteAccumulator, ApiError> {
    let WriteAccumulator {
        mst,
        mut results,
        mut ops,
    } = acc;

    match write {
        WriteOp::Create {
            collection,
            rkey,
            value,
        } => {
            let value = ensure_record_type(value, collection);
            let value = &*value;
            let validation_status = if validate.should_skip() {
                None
            } else {
                Some(
                    validate_record_with_status(
                        value,
                        collection,
                        rkey.as_ref(),
                        validate.requires_lexicon(),
                    )
                    .await?,
                )
            };
            let rkey = rkey.clone().unwrap_or_else(Rkey::generate);
            let key = format!("{}/{}", collection, rkey);
            if mst
                .get(&key)
                .await
                .map_err(|e| ApiError::from_mst_error("read MST for applyWrites create", &e))?
                .is_some()
            {
                return Err(ApiError::InvalidRequest(format!(
                    "Record already exists at {key}"
                )));
            }
            let encoded = EncodedRecord::encode(value)?;
            let record_cid = encoded.cid();
            let new_mst = mst
                .add(&key, record_cid.into_cid())
                .await
                .map_err(|e| ApiError::from_mst_error("add record to MST", &e))?;
            let uri = AtUri::from_parts(did, collection, &rkey);
            results.push(WriteResult::CreateResult {
                uri,
                cid: record_cid.to_string(),
                validation_status,
            });
            ops.push(RecordOp::Create {
                collection: collection.clone(),
                rkey,
                record: encoded,
            });
            Ok(WriteAccumulator {
                mst: new_mst,
                results,
                ops,
            })
        }
        WriteOp::Update {
            collection,
            rkey,
            value,
        } => {
            let value = ensure_record_type(value, collection);
            let value = &*value;
            let validation_status = if validate.should_skip() {
                None
            } else {
                Some(
                    validate_record_with_status(
                        value,
                        collection,
                        Some(rkey),
                        validate.requires_lexicon(),
                    )
                    .await?,
                )
            };
            let key = format!("{}/{}", collection, rkey);
            let prev_record_cid = mst
                .get(&key)
                .await
                .map_err(|e| ApiError::from_mst_error("read update target from MST", &e))?
                .ok_or_else(|| {
                    ApiError::InvalidRequest("Update target record does not exist".into())
                })?;
            let encoded = EncodedRecord::encode(value)?;
            let record_cid = encoded.cid();
            let new_mst = mst
                .update(&key, record_cid.into_cid())
                .await
                .map_err(|e| ApiError::from_mst_error("update record in MST", &e))?;
            let uri = AtUri::from_parts(did, collection, rkey);
            results.push(WriteResult::UpdateResult {
                uri,
                cid: record_cid.to_string(),
                validation_status,
            });
            ops.push(RecordOp::Update {
                collection: collection.clone(),
                rkey: rkey.clone(),
                record: encoded,
                prev: RecordCid::new(prev_record_cid),
            });
            Ok(WriteAccumulator {
                mst: new_mst,
                results,
                ops,
            })
        }
        WriteOp::Delete { collection, rkey } => {
            let key = format!("{}/{}", collection, rkey);
            let prev_record_cid = mst
                .get(&key)
                .await
                .map_err(|e| ApiError::from_mst_error("read delete target from MST", &e))?
                .ok_or_else(|| {
                    ApiError::InvalidRequest("Delete target record does not exist".into())
                })?;
            let new_mst = mst
                .delete(&key)
                .await
                .map_err(|e| ApiError::from_mst_error("delete record from MST", &e))?;
            results.push(WriteResult::DeleteResult {});
            ops.push(RecordOp::Delete {
                collection: collection.clone(),
                rkey: rkey.clone(),
                prev: RecordCid::new(prev_record_cid),
            });
            Ok(WriteAccumulator {
                mst: new_mst,
                results,
                ops,
            })
        }
    }
}

async fn process_writes(
    writes: &[WriteOp],
    initial_mst: Mst<TrackingBlockStore>,
    did: &Did,
    validate: ValidationMode,
) -> Result<WriteAccumulator, ApiError> {
    use futures::stream::{self, TryStreamExt};
    let initial_acc = WriteAccumulator {
        mst: initial_mst,
        results: Vec::new(),
        ops: Vec::new(),
    };
    stream::iter(writes.iter().map(Ok::<_, ApiError>))
        .try_fold(initial_acc, |acc, write| {
            process_single_write(write, acc, did, validate)
        })
        .await
}

async fn execute_apply_writes(
    state: &AppState,
    user_id: uuid::Uuid,
    did: &Did,
    input: &ApplyWritesInput,
    controller_did: Option<&Did>,
    write_summary: Option<serde_json::Value>,
) -> Result<(CommitResult, Vec<WriteResult>), ApiError> {
    let (ctx, mst) = begin_repo_write(state, user_id, input.swap_commit.as_deref()).await?;

    let WriteAccumulator {
        mst: final_mst,
        results,
        ops,
    } = process_writes(&input.writes, mst, did, input.validate).await?;

    let commit_result = finalize_repo_write(
        state,
        ctx,
        final_mst,
        FinalizeParams {
            did,
            user_id,
            controller_did,
            delegation_detail: write_summary,
            ops,
        },
    )
    .await?;

    Ok((commit_result, results))
}

#[derive(Deserialize)]
#[serde(tag = "$type")]
pub enum WriteOp {
    #[serde(rename = "com.atproto.repo.applyWrites#create")]
    Create {
        collection: Nsid,
        rkey: Option<Rkey>,
        value: serde_json::Value,
    },
    #[serde(rename = "com.atproto.repo.applyWrites#update")]
    Update {
        collection: Nsid,
        rkey: Rkey,
        value: serde_json::Value,
    },
    #[serde(rename = "com.atproto.repo.applyWrites#delete")]
    Delete { collection: Nsid, rkey: Rkey },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyWritesInput {
    pub repo: AtIdentifier,
    #[serde(default, deserialize_with = "deserialize_validation_mode")]
    pub validate: ValidationMode,
    pub writes: Vec<WriteOp>,
    pub swap_commit: Option<String>,
}

#[derive(Serialize)]
#[serde(tag = "$type")]
pub enum WriteResult {
    #[serde(rename = "com.atproto.repo.applyWrites#createResult")]
    CreateResult {
        uri: AtUri,
        cid: String,
        #[serde(rename = "validationStatus", skip_serializing_if = "Option::is_none")]
        validation_status: Option<ValidationStatus>,
    },
    #[serde(rename = "com.atproto.repo.applyWrites#updateResult")]
    UpdateResult {
        uri: AtUri,
        cid: String,
        #[serde(rename = "validationStatus", skip_serializing_if = "Option::is_none")]
        validation_status: Option<ValidationStatus>,
    },
    #[serde(rename = "com.atproto.repo.applyWrites#deleteResult")]
    DeleteResult {},
}

#[derive(Serialize)]
pub struct ApplyWritesOutput {
    pub commit: CommitInfo,
    pub results: Vec<WriteResult>,
}

pub async fn apply_writes(
    State(state): State<AppState>,
    auth: Auth<Active>,
    Json(input): Json<ApplyWritesInput>,
) -> Result<Json<ApplyWritesOutput>, ApiError> {
    info!(
        "apply_writes called: repo={}, writes={}",
        input.repo,
        input.writes.len()
    );

    if input.writes.is_empty() {
        return Err(ApiError::InvalidRequest("writes array is empty".into()));
    }
    if input.writes.len() > MAX_BATCH_WRITES {
        return Err(ApiError::InvalidRequest(format!(
            "Too many writes (max {})",
            MAX_BATCH_WRITES
        )));
    }

    let batch_proof = verify_batch_write_scopes(
        &auth,
        &input.writes,
        |w| match w {
            WriteOp::Create { collection, .. } => collection,
            WriteOp::Update { collection, .. } => collection,
            WriteOp::Delete { collection, .. } => collection,
        },
        |w| match w {
            WriteOp::Create { .. } => WriteOpKind::Create,
            WriteOp::Update { .. } => WriteOpKind::Update,
            WriteOp::Delete { .. } => WriteOpKind::Delete,
        },
    )?;

    let principal_did = batch_proof.principal_did();
    let controller_did = batch_proof.controller_did().map(|c| c.into_did());

    if input.repo.as_str() != principal_did.as_str() {
        return Err(ApiError::InvalidRepo(
            "Repo does not match authenticated user".into(),
        ));
    }

    let did = principal_did.into_did();
    require_not_migrated(&state, &did).await?;
    require_verified_or_delegated(&state, batch_proof.user()).await?;

    let user_id: uuid::Uuid = state
        .repos
        .user
        .get_id_by_did(&did)
        .await
        .log_db_err("fetching user for batch write")?
        .ok_or(ApiError::InternalError(Some("User not found".into())))?;

    let write_summary: Option<serde_json::Value> = controller_did.as_ref().map(|_| {
        let writes: Vec<serde_json::Value> = input
            .writes
            .iter()
            .map(|w| match w {
                WriteOp::Create {
                    collection, rkey, ..
                } => json!({
                    "action": "create",
                    "collection": collection,
                    "rkey": rkey
                }),
                WriteOp::Update {
                    collection, rkey, ..
                } => json!({
                    "action": "update",
                    "collection": collection,
                    "rkey": rkey
                }),
                WriteOp::Delete { collection, rkey } => json!({
                    "action": "delete",
                    "collection": collection,
                    "rkey": rkey
                }),
            })
            .collect();
        json!({
            "action": "apply_writes",
            "count": input.writes.len(),
            "writes": writes
        })
    });

    let (commit_result, results) = with_repair_retry(&state, user_id, || {
        execute_apply_writes(
            &state,
            user_id,
            &did,
            &input,
            controller_did.as_ref(),
            write_summary.clone(),
        )
    })
    .await?;

    Ok(Json(ApplyWritesOutput {
        commit: CommitInfo {
            cid: commit_result.commit_cid.to_string(),
            rev: commit_result.rev,
        },
        results,
    }))
}
