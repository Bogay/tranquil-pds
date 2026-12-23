use axum::{Json, body::Bytes, extract::State};
use jacquard_repo::commit::Commit;
use jacquard_repo::storage::BlockStore;
use k256::ecdsa::SigningKey;
use serde_json::json;
use tracing::{debug, error, info, warn};
use tranquil_pds::api::EmptyResponse;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::auth::{Auth, NotTakendown};
use tranquil_pds::oauth::scopes::{AccountAction, AccountAttr};
use tranquil_pds::repo_ops::create_signed_commit;
use tranquil_pds::state::AppState;
use tranquil_pds::sync::import::{ImportError, apply_import, parse_car, prepare_import};
use tranquil_pds::sync::verify::CarVerifier;
use tranquil_types::CidLink;

fn map_car_verify_error(e: tranquil_pds::sync::verify::VerifyError) -> ApiError {
    use tranquil_pds::sync::verify::VerifyError;
    match e {
        VerifyError::DidMismatch {
            commit_did,
            expected_did,
        } => ApiError::InvalidRepo(format!(
            "CAR file is for DID {} but you're authenticated as {}",
            commit_did, expected_did
        )),
        VerifyError::InvalidSignature => ApiError::InvalidRequest(
            "Repo commit signature does not match the DID document signing key".into(),
        ),
        VerifyError::NoSigningKey => {
            ApiError::InvalidRequest("DID document has no atproto signing key".into())
        }
        VerifyError::DidResolutionFailed(msg) => {
            ApiError::InvalidRequest(format!("Could not resolve DID document: {}", msg))
        }
        VerifyError::MstValidationFailed(msg) => {
            ApiError::InvalidRequest(format!("MST validation failed: {}", msg))
        }
        other => {
            error!("CAR verification failed: {:?}", other);
            ApiError::InvalidRequest(format!("CAR verification failed: {}", other))
        }
    }
}

fn map_import_error(e: ImportError, max_blocks: usize) -> ApiError {
    match e {
        ImportError::SizeLimitExceeded => {
            ApiError::PayloadTooLarge(format!("Import exceeds block limit of {max_blocks}"))
        }
        ImportError::RepoNotFound => {
            ApiError::RepoNotFound(Some("Repository not initialized for this account".into()))
        }
        ImportError::InvalidCbor(msg) => {
            ApiError::InvalidRequest(format!("Invalid CBOR data: {msg}"))
        }
        ImportError::InvalidCommit(msg) => {
            ApiError::InvalidRequest(format!("Invalid commit structure: {msg}"))
        }
        ImportError::BlockNotFound(cid) => {
            ApiError::InvalidRequest(format!("Referenced block not found in CAR: {cid}"))
        }
        ImportError::ConcurrentModification => ApiError::InvalidSwap(Some(
            "Repository is being modified by another operation, please retry".into(),
        )),
        ImportError::VerificationFailed(ve) => {
            ApiError::InvalidRequest(format!("CAR verification failed: {ve}"))
        }
        ImportError::DidMismatch { car_did, auth_did } => ApiError::InvalidRequest(format!(
            "CAR file is for DID {car_did} but you're authenticated as {auth_did}"
        )),
        other => {
            error!("Import error: {:?}", other);
            ApiError::InternalError(None)
        }
    }
}

pub async fn import_repo(
    State(state): State<AppState>,
    auth: Auth<NotTakendown>,
    body: Bytes,
) -> Result<Json<EmptyResponse>, ApiError> {
    auth.check_account_scope(AccountAttr::Repo, AccountAction::Manage)?;
    let accepting_imports = tranquil_config::get().import.accepting;
    if !accepting_imports {
        return Err(ApiError::InvalidRequest(
            "Service is not accepting repo imports".into(),
        ));
    }
    let max_size = tranquil_config::get().import.max_size as usize;
    if body.len() > max_size {
        return Err(ApiError::PayloadTooLarge(format!(
            "Import size exceeds limit of {} bytes",
            max_size
        )));
    }
    let did = &auth.did;
    let user = state
        .repos
        .user
        .get_by_did(did)
        .await
        .log_db_err("fetching user")?
        .ok_or(ApiError::AccountNotFound)?;
    if user.takedown_ref.is_some() {
        return Err(ApiError::AccountTakedown);
    }
    let user_id = user.id;
    let (root, blocks) = match parse_car(&body).await {
        Ok((r, b)) => (r, b),
        Err(ImportError::InvalidRootCount) => {
            return Err(ApiError::InvalidRequest(
                "Expected exactly one root in CAR file".into(),
            ));
        }
        Err(ImportError::CarParse(msg)) => {
            return Err(ApiError::InvalidRequest(format!(
                "Failed to parse CAR file: {}",
                msg
            )));
        }
        Err(e) => {
            error!("CAR parsing error: {:?}", e);
            return Err(ApiError::InvalidRequest(format!("Invalid CAR file: {}", e)));
        }
    };
    info!(
        "Importing repo for user {}: {} blocks, root {}",
        did,
        blocks.len(),
        root
    );
    let skip_verification = std::env::var("SKIP_IMPORT_VERIFICATION")
        .ok()
        .map(|v| v == "true" || v == "1")
        .unwrap_or_else(|| {
            tranquil_config::try_get()
                .map(|c| c.import.skip_verification)
                .unwrap_or(false)
        });
    let is_migration = user.inbound_migration && user.deactivated_at.is_some();
    if skip_verification {
        warn!("Skipping all CAR verification for repo import (SKIP_IMPORT_VERIFICATION=true)");
    } else if is_migration {
        let verified = CarVerifier::new()
            .verify_car_structure_only(&root, &blocks)
            .map_err(map_car_verify_error)?;
        debug!(
            "CAR structure verified for migration import: rev={}, data_cid={}",
            verified.rev, verified.data_cid
        );
    } else {
        let verified = CarVerifier::new()
            .verify_car(did, &root, &blocks)
            .await
            .map_err(map_car_verify_error)?;
        debug!(
            "CAR signature and structure verified: rev={}, data_cid={}",
            verified.rev, verified.data_cid
        );
    }
    let max_blocks = tranquil_config::get().import.max_blocks as usize;
    let _write_lock = state.repo_write_locks.lock(user_id).await;
    let existing_repo = state.repos.repo.get_repo(user_id).await.map_err(|e| {
        error!("DB error fetching repo: {:?}", e);
        ApiError::InternalError(None)
    })?;
    let expected_root_cid = existing_repo.as_ref().map(|r| r.repo_root_cid.clone());

    let prepared =
        prepare_import(root, blocks, max_blocks).map_err(|e| map_import_error(e, max_blocks))?;
    let key_row = state
        .repos
        .user
        .get_user_with_key_by_did(did)
        .await
        .map_err(|e| {
            error!("DB error fetching signing key: {:?}", e);
            ApiError::InternalError(None)
        })?
        .ok_or_else(|| {
            error!("No signing key found for user {}", did);
            ApiError::InternalError(Some("Signing key not found".into()))
        })?;
    let key_bytes =
        tranquil_pds::config::decrypt_key(&key_row.key_bytes, key_row.encryption_version).map_err(
            |e| {
                error!("Failed to decrypt signing key: {}", e);
                ApiError::InternalError(None)
            },
        )?;
    let signing_key = SigningKey::from_slice(&key_bytes).map_err(|e| {
        error!("Invalid signing key: {:?}", e);
        ApiError::InternalError(None)
    })?;
    let existing_rev = match existing_repo {
        Some(ref repo) if repo.repo_rev.is_some() => repo.repo_rev.clone(),
        Some(ref repo) => {
            let prev_cid = repo
                .repo_root_cid
                .to_cid()
                .ok_or_else(|| ApiError::InternalError(Some("Invalid repo root CID".into())))?;
            let prev_commit_block = state
                .block_store
                .get(&prev_cid)
                .await
                .map_err(|e| {
                    error!("Failed to load existing commit block: {:?}", e);
                    ApiError::InternalError(None)
                })?
                .ok_or_else(|| {
                    ApiError::InternalError(Some("Existing commit block not found".into()))
                })?;
            let commit = Commit::from_cbor(&prev_commit_block).map_err(|e| {
                error!("Failed to decode existing commit block: {:?}", e);
                ApiError::InternalError(None)
            })?;
            Some(tranquil_pds::types::Tid::from(commit.rev().clone()))
        }
        None => None,
    };
    let prev_revs: Vec<tranquil_pds::types::Tid> = [existing_rev, Some(prepared.rev.clone())]
        .into_iter()
        .flatten()
        .collect();
    let next_rev = tranquil_pds::types::NextRev::try_after_all(prev_revs.iter())
        .map_err(|e| ApiError::InvalidRequest(e.to_string()))?;
    let (commit_bytes, _sig) =
        create_signed_commit(did, prepared.data_cid, &next_rev, None, &signing_key).map_err(
            |e| {
                error!("Failed to create new commit: {}", e);
                ApiError::InternalError(None)
            },
        )?;
    let new_rev_tid = next_rev.into_tid();

    let record_count = apply_import(
        &state.repos.repo,
        user_id,
        prepared,
        expected_root_cid.as_ref(),
    )
    .await
    .map_err(|e| map_import_error(e, max_blocks))?;

    info!(
        "Successfully imported {} records for user {}",
        record_count, did
    );
    let new_root_cid: cid::Cid = state.block_store.put(&commit_bytes).await.map_err(|e| {
        error!("Failed to store new commit block: {:?}", e);
        ApiError::InternalError(None)
    })?;
    let new_root_cid_link = CidLink::from(&new_root_cid);
    state
        .repos
        .repo
        .update_repo_root(user_id, &new_root_cid_link, &new_rev_tid)
        .await
        .map_err(|e| {
            error!("Failed to update repo root: {:?}", e);
            ApiError::InternalError(None)
        })?;
    match tranquil_pds::repo_ops::collect_current_repo_blocks(&state.block_store, &new_root_cid)
        .await
    {
        Ok(reachable) => {
            if !reachable.is_complete() {
                error!(
                    unreadable = reachable.unreadable,
                    "scheduling a structural repair because some blocks of the imported \
                     repo were unreadable"
                );
                tranquil_pds::repo_ops::schedule_repo_repair(&state, user_id);
            }
            state
                .repos
                .repo
                .insert_user_blocks(user_id, &reachable.block_cids, &new_rev_tid)
                .await
                .map_err(|e| {
                    error!("Failed to insert user_blocks: {:?}", e);
                    ApiError::InternalError(None)
                })?;
        }
        Err(e) => {
            error!(
                "Failed to read the imported repo's blocks: {:?}. The root is already updated and \
                 a scheduled structural repair will rebuild user_blocks",
                e
            );
            tranquil_pds::repo_ops::schedule_repo_repair(&state, user_id);
        }
    }
    info!(
        "Created new commit for imported repo: cid={}, rev={}",
        new_root_cid, new_rev_tid
    );
    let is_active = state
        .repos
        .user
        .get_by_did(did)
        .await
        .ok()
        .flatten()
        .is_some_and(|u| u.deactivated_at.is_none() && u.takedown_ref.is_none());
    if is_active
        && let Err(e) = state
            .repos
            .repo
            .insert_sync_event(did, &new_root_cid_link, Some(&new_rev_tid), &commit_bytes)
            .await
    {
        warn!("Failed to sequence import sync event: {:?}", e);
    }
    if tranquil_config::get().server.age_assurance_override {
        let birthdate_pref = json!({
            "$type": "app.bsky.actor.defs#personalDetailsPref",
            "birthDate": "1998-05-06T00:00:00.000Z"
        });
        if let Err(e) = state
            .repos
            .infra
            .insert_account_preference_if_not_exists(
                user_id,
                "app.bsky.actor.defs#personalDetailsPref",
                birthdate_pref,
            )
            .await
        {
            warn!(
                "Failed to set default birthdate preference for migrated user: {:?}",
                e
            );
        }
    }
    Ok(Json(EmptyResponse {}))
}
