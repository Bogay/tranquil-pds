use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{debug, error, info};
use tranquil_accounts::{did::verify_did_web, provision::resolve_kem_key};
use tranquil_db_traits::EncryptedKemKey;
use tranquil_pds::api::error::ApiError;
use tranquil_pds::api::invite::check_registration_invite;
use tranquil_pds::auth::{ServiceTokenVerifier, extract_auth_token_from_header, is_service_token};
use tranquil_pds::rate_limit::{AccountCreationLimit, RateLimited};
use tranquil_pds::state::AppState;
use tranquil_pds::types::{CidLink, Did, Handle, Nsid, PlainPassword};
use tranquil_pds::validation::validate_password;
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAccountInput {
    pub handle: String,
    pub email: Option<String>,
    pub password: PlainPassword,
    pub invite_code: Option<String>,
    pub did: Option<String>,
    pub did_type: Option<String>,
    pub signing_key: Option<Did>,
    pub kem_key: Option<Did>,
    pub verification_channel: Option<tranquil_db_traits::CommsChannel>,
    pub discord_username: Option<String>,
    pub telegram_username: Option<String>,
    pub signal_username: Option<String>,
    pub request_uri: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateAccountOutput {
    pub handle: Handle,
    pub did: Did,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub did_doc: Option<serde_json::Value>,
    pub access_jwt: String,
    pub refresh_jwt: String,
    pub verification_required: bool,
    pub verification_channel: tranquil_db_traits::CommsChannel,
}

async fn try_reactivate_migration(
    state: &AppState,
    did: &Did,
    handle: &Handle,
    email: &Option<String>,
    comms: &tranquil_accounts::provision::CommsUsernames,
    verification_channel: tranquil_db_traits::CommsChannel,
    verification_recipient: &tranquil_pds::comms::VerificationTarget,
) -> Option<Response> {
    let reactivate_input = tranquil_db_traits::MigrationReactivationInput {
        did: did.clone(),
        new_handle: handle.clone(),
        new_email: email.clone(),
        new_discord_username: comms.discord.clone(),
        new_telegram_username: comms.telegram.clone(),
        new_signal_username: comms.signal.clone(),
        new_preferred_channel: verification_channel,
    };
    match state
        .repos
        .user
        .reactivate_migration_account(&reactivate_input)
        .await
    {
        Ok(reactivated) => {
            info!(did = %did, old_handle = ?reactivated.old_handle, new_handle = %handle, "Preparing existing account for inbound migration");
            let secret_key_bytes = match state
                .repos
                .user
                .get_user_key_by_id(reactivated.user_id)
                .await
            {
                Ok(Some(key_info)) => {
                    match tranquil_pds::config::decrypt_key(
                        &key_info.key_bytes,
                        key_info.encryption_version,
                    ) {
                        Ok(k) => k,
                        Err(e) => {
                            error!("Error decrypting key for reactivated account: {:?}", e);
                            return Some(ApiError::InternalError(None).into_response());
                        }
                    }
                }
                _ => {
                    error!("No signing key found for reactivated account");
                    return Some(
                        ApiError::InternalError(Some("Account signing key not found".into()))
                            .into_response(),
                    );
                }
            };
            let access_meta =
                match tranquil_pds::auth::create_access_token_with_metadata(did, &secret_key_bytes)
                {
                    Ok(m) => m,
                    Err(e) => {
                        error!("Error creating access token: {:?}", e);
                        return Some(ApiError::InternalError(None).into_response());
                    }
                };
            let refresh_meta = match tranquil_pds::auth::create_refresh_token_with_metadata(
                did,
                &secret_key_bytes,
            ) {
                Ok(m) => m,
                Err(e) => {
                    error!("Error creating refresh token: {:?}", e);
                    return Some(ApiError::InternalError(None).into_response());
                }
            };
            let session_data = tranquil_db_traits::SessionTokenCreate {
                did: did.clone(),
                access_jti: access_meta.jti.clone(),
                refresh_jti: refresh_meta.jti.clone(),
                access_expires_at: access_meta.expires_at,
                refresh_expires_at: refresh_meta.expires_at,
                login_type: tranquil_db_traits::LoginType::Modern,
                mfa_verified: false,
                scope: Some(tranquil_pds::auth::legacy_session_scopes(true)),
                controller_did: None,
                app_password_name: None,
            };
            if let Err(e) = state.repos.session.create_session(&session_data).await {
                error!("Error creating session: {:?}", e);
                return Some(ApiError::InternalError(None).into_response());
            }
            tranquil_accounts::provision::enqueue_migration_verification(
                state,
                reactivated.user_id,
                did,
                verification_channel,
                verification_recipient,
            )
            .await;
            Some(
                (
                    StatusCode::OK,
                    Json(CreateAccountOutput {
                        handle: handle.clone(),
                        did: did.clone(),
                        did_doc: state.did_resolver.fetch_did_document(did).await.ok(),
                        access_jwt: access_meta.token,
                        refresh_jwt: refresh_meta.token,
                        verification_required: !tranquil_config::get()
                            .server
                            .disable_account_verification_gate,
                        verification_channel,
                    }),
                )
                    .into_response(),
            )
        }
        Err(tranquil_db_traits::MigrationReactivationError::NotFound) => None,
        Err(tranquil_db_traits::MigrationReactivationError::NotDeactivated) => {
            Some(ApiError::AccountAlreadyExists.into_response())
        }
        Err(tranquil_db_traits::MigrationReactivationError::HandleTaken) => {
            Some(ApiError::HandleTaken.into_response())
        }
        Err(e) => {
            error!("Error reactivating migration account: {:?}", e);
            Some(ApiError::InternalError(None).into_response())
        }
    }
}

pub async fn create_account(
    State(state): State<AppState>,
    _rate_limit: RateLimited<AccountCreationLimit>,
    headers: HeaderMap,
    Json(input): Json<CreateAccountInput>,
) -> Response {
    let is_potential_migration = input
        .did
        .as_ref()
        .map(|d| d.starts_with("did:plc:"))
        .unwrap_or(false);
    if is_potential_migration {
        info!(
            "[MIGRATION] createAccount called for potential migration did={:?} handle={}",
            input.did, input.handle
        );
    } else {
        info!("create_account called");
    }

    let migration_auth = if let Some(extracted) = extract_auth_token_from_header(
        tranquil_pds::util::get_header_str(&headers, http::header::AUTHORIZATION),
    ) {
        let token = extracted.token;
        if is_service_token(&token) {
            let verifier = ServiceTokenVerifier::new();
            let create_account_lxm = Nsid::new("com.atproto.server.createAccount")
                .expect("com.atproto.server.createAccount is a valid NSID");
            match verifier
                .verify_service_token(&token, Some(&create_account_lxm))
                .await
            {
                Ok(claims) => {
                    debug!("Service token verified for migration: iss={}", claims.iss);
                    Some(claims.iss)
                }
                Err(e) => {
                    error!("Service token verification failed: {:?}", e);
                    return ApiError::AuthenticationFailed(Some(format!(
                        "Service token verification failed: {}",
                        e
                    )))
                    .into_response();
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let is_did_web_byod = migration_auth.is_some()
        && input
            .did
            .as_ref()
            .map(|d| d.starts_with("did:web:"))
            .unwrap_or(false);

    let is_migration = migration_auth.is_some()
        && input
            .did
            .as_ref()
            .map(|d| d.starts_with("did:plc:"))
            .unwrap_or(false);

    if (is_migration || is_did_web_byod)
        && let (Some(provided_did), Some(auth_did)) = (input.did.as_ref(), migration_auth.as_ref())
    {
        if provided_did != auth_did.as_str() {
            info!(
                "[MIGRATION] createAccount: Service token mismatch - token_did={} provided_did={}",
                auth_did, provided_did
            );
            return ApiError::AuthorizationError(format!(
                "Service token issuer {} does not match DID {}",
                auth_did, provided_did
            ))
            .into_response();
        }
        if is_did_web_byod {
            info!(did = %provided_did, "Processing did:web BYOD account creation");
        } else {
            info!(
                "[MIGRATION] createAccount: Service token verified, processing migration for did={}",
                provided_did
            );
        }
    }

    let cfg = tranquil_config::get();
    let handle = match tranquil_pds::api::validation::resolve_handle_input(&input.handle) {
        Ok(h) => h,
        Err(e) => return ApiError::from(e).into_response(),
    };
    let email: Option<String> = input
        .email
        .as_ref()
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    if let Some(email) = &email
        && tranquil_types::EmailAddress::new(email).is_err()
    {
        return ApiError::InvalidEmail.into_response();
    }
    let verification_channel = input
        .verification_channel
        .unwrap_or(tranquil_db_traits::CommsChannel::Email);
    let verification_recipient =
        match tranquil_accounts::verification::extract_verification_recipient(
            verification_channel,
            &tranquil_accounts::verification::ChannelInput {
                email: input.email.as_deref(),
                discord_username: input.discord_username.as_deref(),
                telegram_username: input.telegram_username.as_deref(),
                signal_username: input.signal_username.as_deref(),
            },
        ) {
            Ok(r) => r,
            Err(e) => return e.into_response(),
        };
    let hostname = &cfg.server.hostname;
    let key_result =
        match tranquil_accounts::provision::resolve_signing_key(&state, input.signing_key.as_ref())
            .await
        {
            Ok(k) => k,
            Err(e) => return e.into_response(),
        };
    let secret_key_bytes = key_result.secret_key_bytes;
    let signing_key = key_result.signing_key;
    let reserved_key_id = key_result.reserved_key_id;
    let kem_key = match resolve_kem_key(&state, input.kem_key.as_ref()).await {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    let encrypted_kem_key = EncryptedKemKey {
        key_bytes: kem_key.encrypted_key_bytes,
        encryption_version: kem_key.encryption_version,
    };
    let did_type = input.did_type.as_deref().unwrap_or("plc");
    let did: Did = match did_type {
        "web" => {
            let self_hosted_did = match tranquil_accounts::did::create_self_hosted_did_web(&handle)
            {
                Ok(d) => d,
                Err(e) => return e.into_response(),
            };
            info!(did = %self_hosted_did, "Creating self-hosted did:web account (subdomain)");
            self_hosted_did
        }
        "web-external" => {
            let d = match &input.did {
                Some(d) if !d.trim().is_empty() => d,
                _ => {
                    return ApiError::InvalidRequest(
                        "External did:web requires the 'did' field to be provided".into(),
                    )
                    .into_response();
                }
            };
            if !d.starts_with("did:web:") {
                return ApiError::InvalidDid("External DID must be a did:web".into())
                    .into_response();
            }
            if !is_did_web_byod
                && let Err(e) =
                    verify_did_web(d, hostname, &input.handle, input.signing_key.as_ref()).await
            {
                return ApiError::InvalidDid(e.to_string()).into_response();
            }
            info!(did = %d, "Creating external did:web account");
            match d.parse() {
                Ok(d) => d,
                Err(_) => return ApiError::InvalidDid("Invalid DID format".into()).into_response(),
            }
        }
        _ => {
            if let Some(d) = &input.did {
                if d.starts_with("did:plc:") && is_migration {
                    info!(did = %d, "Migration with existing did:plc");
                    match d.parse() {
                        Ok(d) => d,
                        Err(_) => {
                            return ApiError::InvalidDid("Invalid DID format".into())
                                .into_response();
                        }
                    }
                } else if d.starts_with("did:web:") {
                    if !is_did_web_byod
                        && let Err(e) =
                            verify_did_web(d, hostname, &input.handle, input.signing_key.as_ref())
                                .await
                    {
                        return ApiError::InvalidDid(e.to_string()).into_response();
                    }
                    match d.parse() {
                        Ok(d) => d,
                        Err(_) => {
                            return ApiError::InvalidDid("Invalid DID format".into())
                                .into_response();
                        }
                    }
                } else if !d.trim().is_empty() {
                    return ApiError::InvalidDid(
                        "Only did:web DIDs can be provided; leave empty for did:plc. For migration with existing did:plc, provide service auth.".into()
                    )
                    .into_response();
                } else {
                    match tranquil_accounts::provision::submit_plc_genesis(
                        &state,
                        &signing_key,
                        &handle,
                        kem_key.did_key,
                    )
                    .await
                    {
                        Ok(did) => did,
                        Err(e) => return e.into_response(),
                    }
                }
            } else {
                match tranquil_accounts::provision::submit_plc_genesis(
                    &state,
                    &signing_key,
                    &handle,
                    kem_key.did_key,
                )
                .await
                {
                    Ok(did) => did,
                    Err(e) => return e.into_response(),
                }
            }
        }
    };
    let comms = tranquil_accounts::provision::normalize_comms_usernames(
        input.discord_username.as_deref(),
        input.telegram_username.as_deref(),
        input.signal_username.as_deref(),
    );
    if is_migration
        && let Some(response) = try_reactivate_migration(
            &state,
            &did,
            &handle,
            &email,
            &comms,
            verification_channel,
            &verification_recipient,
        )
        .await
    {
        return response;
    }

    let handle_available = match state
        .repos
        .user
        .check_handle_available_for_new_account(&handle)
        .await
    {
        Ok(available) => available,
        Err(e) => {
            error!("Error checking handle availability: {:?}", e);
            return ApiError::InternalError(None).into_response();
        }
    };
    if !handle_available {
        return ApiError::HandleTaken.into_response();
    }

    let invite_registration =
        match check_registration_invite(&state, input.invite_code.as_deref()).await {
            Ok(outcome) => outcome,
            Err(e) => return e.into_response(),
        };

    if let Err(e) = validate_password(&input.password) {
        return ApiError::InvalidRequest(e.to_string()).into_response();
    }

    let password_hash =
        match tranquil_accounts::credentials::hash_password_async(&input.password).await {
            Ok(h) => h,
            Err(e) => return e.into_response(),
        };

    let deactivated_at: Option<chrono::DateTime<chrono::Utc>> = if is_migration || is_did_web_byod {
        Some(chrono::Utc::now())
    } else {
        None
    };

    let repo = match tranquil_accounts::provision::init_genesis_repo(
        &state,
        &did,
        &signing_key,
        &secret_key_bytes,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    let commit_cid = CidLink::from(&repo.commit_cid);
    let repo_rev = repo.repo_rev.clone();

    let birthdate_pref = if tranquil_config::get().server.age_assurance_override {
        Some(json!({
            "$type": "app.bsky.actor.defs#personalDetailsPref",
            "birthDate": "1998-05-06T00:00:00.000Z"
        }))
    } else {
        None
    };

    let preferred_comms_channel = verification_channel;
    let repo_for_seq = repo.clone();

    let create_input = tranquil_db_traits::CreatePasswordAccountInput {
        handle: handle.clone(),
        email: email.clone(),
        did: did.clone(),
        password_hash: Some(password_hash),
        preferred_comms_channel,
        discord_username: comms.discord,
        telegram_username: comms.telegram,
        signal_username: comms.signal,
        deactivated_at,
        inbound_migration: is_migration || is_did_web_byod,
        encrypted_key_bytes: repo.encrypted_key_bytes,
        encryption_version: tranquil_pds::config::ENCRYPTION_VERSION,
        reserved_key_id,
        reserved_kem_key: kem_key.reserved_key,
        commit_cid: commit_cid.clone(),
        repo_rev: repo_rev.clone(),
        genesis_block_cids: repo.genesis_block_cids,
        invite_code: invite_registration.into_invite_code(),
        birthdate_pref,
        kem_key: Some(encrypted_kem_key),
    };

    let create_result = match state
        .repos
        .user
        .create_password_account(&create_input)
        .await
    {
        Ok(r) => r,
        Err(tranquil_db_traits::CreateAccountError::HandleTaken) => {
            return ApiError::HandleNotAvailable(None).into_response();
        }
        Err(tranquil_db_traits::CreateAccountError::EmailTaken) => {
            return ApiError::EmailTaken.into_response();
        }
        Err(tranquil_db_traits::CreateAccountError::DidExists) => {
            return ApiError::AccountAlreadyExists.into_response();
        }
        Err(tranquil_db_traits::CreateAccountError::InviteCodeUnavailable) => {
            return ApiError::InvalidInviteCode.into_response();
        }
        Err(e) => {
            error!("Error creating password account: {:?}", e);
            return ApiError::InternalError(None).into_response();
        }
    };
    let user_id = create_result.user_id;
    if let Some(request_uri) = input.request_uri.as_deref() {
        tranquil_accounts::provision::bind_oauth_registration(&state, request_uri, &did).await;
    }
    if !is_migration && !is_did_web_byod {
        tranquil_accounts::provision::sequence_new_account(
            &state,
            &did,
            &handle,
            &repo_for_seq,
            &input.handle,
        )
        .await;
    }
    if is_migration {
        tranquil_accounts::provision::enqueue_migration_verification(
            &state,
            user_id,
            &did,
            verification_channel,
            &verification_recipient,
        )
        .await;
    } else {
        tranquil_accounts::provision::enqueue_signup_verification(
            &state,
            user_id,
            &did,
            verification_channel,
            &verification_recipient,
        )
        .await;
    }

    let session = match tranquil_accounts::provision::create_and_store_session(
        &state,
        &did,
        &secret_key_bytes,
        &tranquil_pds::auth::legacy_session_scopes(true),
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };

    let did_doc = state.did_resolver.fetch_did_document(&did).await.ok();

    if is_migration {
        info!(
            "[MIGRATION] createAccount: SUCCESS - Account ready for migration did={} handle={}",
            did, handle
        );
    }

    (
        StatusCode::OK,
        Json(CreateAccountOutput {
            handle: handle.clone(),
            did,
            did_doc,
            access_jwt: session.access_jwt,
            refresh_jwt: session.refresh_jwt,
            verification_required: !cfg.server.disable_account_verification_gate,
            verification_channel,
        }),
    )
        .into_response()
}
