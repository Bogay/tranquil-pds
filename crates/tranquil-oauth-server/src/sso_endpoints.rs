use axum::{
    Form, Json,
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use tranquil_db_traits::{SsoAction, SsoProviderType};
use tranquil_types::RequestId;

use tranquil_pds::api::error::ApiError;
use tranquil_pds::api::invite::check_registration_invite;
use tranquil_pds::auth::extractor::extract_auth_token_from_header;
use tranquil_pds::auth::scope_check::check_account_scope;
use tranquil_pds::auth::{generate_app_password, validate_bearer_token_cached};
use tranquil_pds::oauth::AuthStage;
use tranquil_pds::oauth::scopes::{AccountAction, AccountAttr};
use tranquil_pds::rate_limit::{
    AccountCreationLimit, RateLimited, SsoCallbackLimit, SsoInitiateLimit, SsoUnlinkLimit,
    check_user_rate_limit_with_message,
};
use tranquil_pds::sso::SsoConfig;
use tranquil_pds::state::AppState;

use crate::endpoints::authorize::{
    SecondFactorRequirement, UNDELIVERABLE_CODE, begin_second_factor,
};

fn generate_nonce() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Debug, Serialize)]
pub struct SsoProviderInfo {
    pub provider: SsoProviderType,
    pub name: String,
    pub icon: String,
}

#[derive(Debug, Serialize)]
pub struct SsoProvidersResponse {
    pub providers: Vec<SsoProviderInfo>,
}

pub async fn get_sso_providers(State(state): State<AppState>) -> Json<SsoProvidersResponse> {
    let providers = state
        .sso_manager
        .enabled_providers()
        .iter()
        .map(|(t, name, icon)| SsoProviderInfo {
            provider: *t,
            name: name.to_string(),
            icon: icon.to_string(),
        })
        .collect();

    Json(SsoProvidersResponse { providers })
}

#[derive(Debug, Deserialize)]
pub struct SsoInitiateRequest {
    pub provider: SsoProviderType,
    pub request_uri: Option<String>,
    pub action: Option<SsoAction>,
}

#[derive(Debug, Serialize)]
pub struct SsoInitiateResponse {
    pub redirect_url: String,
}

pub async fn sso_initiate(
    State(state): State<AppState>,
    _rate_limit: RateLimited<SsoInitiateLimit>,
    headers: HeaderMap,
    Json(input): Json<SsoInitiateRequest>,
) -> Result<Json<SsoInitiateResponse>, ApiError> {
    if let Some(ref uri) = input.request_uri
        && uri.len() > 500
    {
        return Err(ApiError::InvalidRequest("Request URI too long".into()));
    }

    let provider_type = input.provider;

    let provider = state
        .sso_manager
        .get_provider(provider_type)
        .ok_or(ApiError::SsoProviderNotEnabled)?;

    let action = input.action.unwrap_or(SsoAction::Login);

    let is_standalone = action == SsoAction::Register && input.request_uri.is_none();
    let request_uri = input
        .request_uri
        .clone()
        .unwrap_or_else(|| "standalone".to_string());

    let auth_did = match action {
        SsoAction::Link => {
            let auth_header = headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            let extracted =
                extract_auth_token_from_header(auth_header).ok_or(ApiError::SsoNotAuthenticated)?;
            let auth_user = validate_bearer_token_cached(
                state.repos.user.as_ref(),
                state.cache.as_ref(),
                &extracted.token,
            )
            .await
            .map_err(|_| ApiError::SsoNotAuthenticated)?;

            check_account_scope(
                &auth_user.auth_source,
                auth_user.scope.as_deref(),
                AccountAttr::Wildcard,
                AccountAction::Manage,
            )?;

            Some(auth_user.did)
        }
        SsoAction::Register if is_standalone => None,
        _ => {
            let request_id = RequestId::new(request_uri.clone());
            let _request_data = state
                .repos
                .oauth
                .get_authorization_request(&request_id)
                .await?
                .ok_or(ApiError::InvalidRequest(
                    "Authorization request not found or expired".into(),
                ))?;
            None
        }
    };

    let sso_state = tranquil_pds::util::generate_random_token();
    let nonce = generate_nonce();
    let redirect_uri = SsoConfig::get_redirect_uri();

    let auth_result = provider
        .build_auth_url(&sso_state, redirect_uri, Some(&nonce))
        .await
        .map_err(|e| {
            tracing::error!("Failed to build auth URL: {:?}", e);
            ApiError::InternalError(Some("Failed to build authorization URL".into()))
        })?;

    state
        .repos
        .sso
        .create_sso_auth_state(
            &sso_state,
            &request_uri,
            provider_type,
            action,
            Some(&nonce),
            auth_result.code_verifier.as_deref(),
            auth_did.as_ref(),
        )
        .await?;

    tracing::debug!(
        provider = %provider_type.as_str(),
        action = %action,
        "SSO flow initiated"
    );

    Ok(Json(SsoInitiateResponse {
        redirect_url: auth_result.url,
    }))
}

#[derive(Debug, Deserialize)]
pub struct SsoCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SsoCallbackForm {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

fn redirect_to_error(message: &str) -> Response {
    let encoded = urlencoding::encode(message);
    Redirect::to(&format!("/app/oauth/error?error={}", encoded)).into_response()
}

fn redirect_to_login_with_error(request_uri: &str, message: &str) -> Response {
    let uri_encoded = urlencoding::encode(request_uri);
    let msg_encoded = urlencoding::encode(message);
    Redirect::to(&format!(
        "/app/oauth/login?request_uri={}&error={}",
        uri_encoded, msg_encoded
    ))
    .into_response()
}

pub async fn sso_callback(
    State(state): State<AppState>,
    _rate_limit: RateLimited<SsoCallbackLimit>,
    headers: axum::http::HeaderMap,
    Query(query): Query<SsoCallbackQuery>,
) -> Response {
    sso_callback_internal(&state, &headers, query).await
}

async fn sso_callback_internal(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    query: SsoCallbackQuery,
) -> Response {
    tracing::debug!(
        has_code = query.code.is_some(),
        has_state = query.state.is_some(),
        has_error = query.error.is_some(),
        "SSO callback received"
    );

    if let Some(ref error) = query.error {
        tracing::warn!(
            error = %error,
            error_description = ?query.error_description,
            "SSO provider returned error"
        );
        if error.len() > 100 {
            return redirect_to_error("Invalid error response");
        }
        let desc = query
            .error_description
            .as_ref()
            .map(|d| if d.len() > 500 { "Error" } else { d.as_str() })
            .unwrap_or_default();
        return redirect_to_error(&format!("{}: {}", error, desc));
    }

    let (code, sso_state) = match (&query.code, &query.state) {
        (Some(c), Some(s)) if c.len() <= 2000 && s.len() <= 100 => (c.clone(), s.clone()),
        (Some(_), Some(_)) => return redirect_to_error("Invalid callback parameters"),
        _ => return redirect_to_error("Missing code or state parameter"),
    };

    let auth_state = match state.repos.sso.consume_sso_auth_state(&sso_state).await {
        Ok(Some(s)) => s,
        Ok(None) => return redirect_to_error("SSO session expired or invalid"),
        Err(e) => {
            tracing::error!("SSO state lookup failed: {:?}", e);
            return redirect_to_error("Database error");
        }
    };

    tracing::debug!(
        provider = %auth_state.provider.as_str(),
        action = %auth_state.action,
        request_uri = %auth_state.request_uri,
        "SSO auth state retrieved"
    );

    let is_standalone = auth_state.request_uri == "standalone";

    let provider = match state.sso_manager.get_provider(auth_state.provider) {
        Some(p) => p,
        None => return redirect_to_error("Provider no longer available"),
    };

    let redirect_uri = SsoConfig::get_redirect_uri();

    let token_resp = match provider
        .exchange_code(&code, redirect_uri, auth_state.code_verifier.as_deref())
        .await
    {
        Ok(t) => t,
        Err(e) => {
            tracing::error!("SSO token exchange failed: {:?}", e);
            if is_standalone {
                return redirect_to_error(
                    "Failed to exchange authorization code. Please try again.",
                );
            }
            return redirect_to_login_with_error(
                &auth_state.request_uri,
                "Failed to exchange authorization code",
            );
        }
    };

    let user_info = match provider
        .get_user_info(
            &token_resp.access_token,
            token_resp.id_token.as_deref(),
            auth_state.nonce.as_deref(),
        )
        .await
    {
        Ok(u) => u,
        Err(e) => {
            tracing::error!("SSO user info fetch failed: {:?}", e);
            if is_standalone {
                return redirect_to_error(
                    "Failed to get user information from provider. Please try again.",
                );
            }
            return redirect_to_login_with_error(
                &auth_state.request_uri,
                "Failed to get user information from provider",
            );
        }
    };

    match auth_state.action {
        SsoAction::Login => {
            handle_sso_login(
                state,
                headers,
                &auth_state.request_uri,
                auth_state.provider,
                &user_info,
            )
            .await
        }
        SsoAction::Link => {
            let did = match auth_state.did {
                Some(d) => d,
                None => return redirect_to_error("Not authenticated"),
            };
            handle_sso_link(state, did, auth_state.provider, &user_info).await
        }
        SsoAction::Register => {
            handle_sso_register(
                state,
                &auth_state.request_uri,
                auth_state.provider,
                &user_info,
            )
            .await
        }
    }
}

pub async fn sso_callback_post(
    State(state): State<AppState>,
    _rate_limit: RateLimited<SsoCallbackLimit>,
    headers: axum::http::HeaderMap,
    Form(form): Form<SsoCallbackForm>,
) -> Response {
    tracing::debug!(
        has_code = form.code.is_some(),
        has_state = form.state.is_some(),
        has_error = form.error.is_some(),
        has_user = form.user.is_some(),
        "SSO callback (POST/form_post) received"
    );

    let query = SsoCallbackQuery {
        code: form.code,
        state: form.state,
        error: form.error,
        error_description: form.error_description,
    };

    sso_callback_internal(&state, &headers, query).await
}

fn generate_registration_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

async fn handle_sso_login(
    state: &AppState,
    headers: &axum::http::HeaderMap,
    request_uri: &str,
    provider: SsoProviderType,
    user_info: &tranquil_pds::sso::providers::SsoUserInfo,
) -> Response {
    let identity = match state
        .repos
        .sso
        .get_external_identity_by_provider(provider, &user_info.provider_user_id)
        .await
    {
        Ok(Some(id)) => id,
        Ok(None) => {
            let token = generate_registration_token();
            if let Err(e) = state
                .repos
                .sso
                .create_pending_registration(
                    &token,
                    request_uri,
                    provider,
                    &user_info.provider_user_id,
                    user_info.username.as_deref(),
                    user_info.email.as_deref(),
                    user_info.email_verified.unwrap_or(false),
                )
                .await
            {
                tracing::error!("Failed to create pending registration: {:?}", e);
                return redirect_to_error("Database error");
            }
            return Redirect::to(&format!(
                "/app/oauth/sso-register?token={}",
                urlencoding::encode(&token),
            ))
            .into_response();
        }
        Err(e) => {
            tracing::error!("SSO identity lookup failed: {:?}", e);
            return redirect_to_error("Database error");
        }
    };

    let login_blocked = match state
        .repos
        .user
        .get_session_info_by_did(&identity.did)
        .await
    {
        Ok(Some(info)) => {
            tranquil_accounts::verification::verification_blocks_login(&info.channel_verification)
        }
        Ok(None) => {
            tracing::error!("User not found for SSO login: {}", identity.did);
            return redirect_to_error("Account not found");
        }
        Err(e) => {
            tracing::error!("Database error checking verification status: {:?}", e);
            return redirect_to_error("Database error");
        }
    };

    if login_blocked {
        tracing::warn!(
            did = %identity.did,
            provider = %provider.as_str(),
            "SSO login attempt for unverified account"
        );
        return redirect_to_login_with_error(
            request_uri,
            "Please verify your account before logging in",
        );
    }

    if let Err(e) = state
        .repos
        .sso
        .update_external_identity_login(
            identity.id,
            user_info.username.as_deref(),
            user_info.email.as_deref(),
        )
        .await
    {
        tracing::warn!("Failed to update external identity last login: {:?}", e);
    }

    let request_id = RequestId::new(request_uri.to_string());
    let device_cookie = crate::endpoints::authorize::extract_device_cookie(headers);
    let hostname = &tranquil_config::get().server.hostname;

    let requirement = match begin_second_factor(
        state,
        &identity.did,
        &request_id,
        device_cookie.as_ref(),
    )
    .await
    {
        Ok(req) => req,
        Err(e) => {
            tracing::error!(did = %identity.did, error = %e, "begin_second_factor failed in handle_sso_login");
            return redirect_to_error("Failed to authenticate");
        }
    };

    let (stage, redirect_path, notice) = match requirement {
        SecondFactorRequirement::None => (
            AuthStage::Complete,
            format!(
                "/app/oauth/consent?request_uri={}",
                urlencoding::encode(request_uri)
            ),
            None,
        ),
        SecondFactorRequirement::Totp => (
            AuthStage::FirstFactor,
            format!(
                "/app/oauth/totp?request_uri={}",
                urlencoding::encode(request_uri)
            ),
            None,
        ),
        SecondFactorRequirement::Code { channel, notice } => (
            AuthStage::FirstFactor,
            format!(
                "/app/oauth/2fa?request_uri={}&channel={}",
                urlencoding::encode(request_uri),
                urlencoding::encode(channel)
            ),
            Some(notice),
        ),
    };

    if let Err(e) = state
        .repos
        .oauth
        .set_authorization_did(&request_id, &identity.did, None, stage)
        .await
    {
        tracing::error!("Failed to set authorization DID: {:?}", e);
        return redirect_to_error("Failed to authenticate");
    }

    if let Some(notice) = notice
        && let Err(e) = notice.dispatch(state, hostname, &identity.did).await
    {
        tracing::error!("Failed to dispatch 2FA notice: {:?}", e);
        return redirect_to_error(UNDELIVERABLE_CODE);
    }

    tracing::info!(
        did = %identity.did,
        provider = %provider.as_str(),
        provider_user_id = %user_info.provider_user_id,
        stage = ?stage,
        "SSO login successful"
    );

    Redirect::to(&redirect_path).into_response()
}

async fn handle_sso_link(
    state: &AppState,
    did: tranquil_types::Did,
    provider: SsoProviderType,
    user_info: &tranquil_pds::sso::providers::SsoUserInfo,
) -> Response {
    let existing = state
        .repos
        .sso
        .get_external_identity_by_provider(provider, &user_info.provider_user_id)
        .await;

    match existing {
        Ok(Some(existing_id)) => {
            if existing_id.did != did {
                tracing::warn!(
                    provider = %provider.as_str(),
                    provider_user_id = %user_info.provider_user_id,
                    existing_did = %existing_id.did,
                    requested_did = %did,
                    "SSO account already linked to different user"
                );
                return Redirect::to(&format!(
                    "/app/security?error={}",
                    urlencoding::encode("This SSO account is already linked to a different user")
                ))
                .into_response();
            }
            tracing::info!(
                did = %did,
                provider = %provider.as_str(),
                "SSO account already linked to this user"
            );
            return Redirect::to("/app/security?sso_linked=true").into_response();
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!("Failed to check existing identity: {:?}", e);
            return Redirect::to(&format!(
                "/app/security?error={}",
                urlencoding::encode("Database error")
            ))
            .into_response();
        }
    }

    if let Err(e) = state
        .repos
        .sso
        .create_external_identity(
            &did,
            provider,
            &user_info.provider_user_id,
            user_info.username.as_deref(),
            user_info.email.as_deref(),
        )
        .await
    {
        tracing::error!("Failed to create external identity: {:?}", e);
        return Redirect::to(&format!(
            "/app/security?error={}",
            urlencoding::encode("Failed to link account")
        ))
        .into_response();
    }

    tracing::info!(
        did = %did,
        provider = %provider.as_str(),
        provider_user_id = %user_info.provider_user_id,
        "Successfully linked SSO account"
    );
    Redirect::to("/app/security?sso_linked=true").into_response()
}

async fn handle_sso_register(
    state: &AppState,
    request_uri: &str,
    provider: SsoProviderType,
    user_info: &tranquil_pds::sso::providers::SsoUserInfo,
) -> Response {
    match state
        .repos
        .sso
        .get_external_identity_by_provider(provider, &user_info.provider_user_id)
        .await
    {
        Ok(Some(_)) => {
            return redirect_to_error(
                "This account is already linked to an existing user. Please sign in instead.",
            );
        }
        Ok(None) => {}
        Err(e) => {
            tracing::error!("SSO identity lookup failed: {:?}", e);
            return redirect_to_error("Database error");
        }
    }

    let token = generate_registration_token();
    if let Err(e) = state
        .repos
        .sso
        .create_pending_registration(
            &token,
            request_uri,
            provider,
            &user_info.provider_user_id,
            user_info.username.as_deref(),
            user_info.email.as_deref(),
            user_info.email_verified.unwrap_or(false),
        )
        .await
    {
        tracing::error!("Failed to create pending registration: {:?}", e);
        return redirect_to_error("Database error");
    }
    Redirect::to(&format!(
        "/app/oauth/sso-register?token={}",
        urlencoding::encode(&token),
    ))
    .into_response()
}

#[derive(Debug, Serialize)]
pub struct LinkedAccountInfo {
    pub id: String,
    pub provider: SsoProviderType,
    pub provider_name: String,
    pub provider_username: Option<String>,
    pub provider_email: Option<String>,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct LinkedAccountsResponse {
    pub accounts: Vec<LinkedAccountInfo>,
}

pub async fn get_linked_accounts(
    State(state): State<AppState>,
    auth: tranquil_pds::auth::Auth<tranquil_pds::auth::Active>,
) -> Result<Json<LinkedAccountsResponse>, ApiError> {
    let identities = state
        .repos
        .sso
        .get_external_identities_by_did(&auth.did)
        .await?;

    let accounts = identities
        .into_iter()
        .map(|id| LinkedAccountInfo {
            id: id.id.to_string(),
            provider: id.provider,
            provider_name: id.provider.display_name().to_string(),
            provider_username: id.provider_username.map(|u| u.into_inner()),
            provider_email: id.provider_email.map(|e| e.into_inner()),
            created_at: id.created_at.to_rfc3339(),
            last_login_at: id.last_login_at.map(|t| t.to_rfc3339()),
        })
        .collect();

    Ok(Json(LinkedAccountsResponse { accounts }))
}

#[derive(Debug, Deserialize)]
pub struct UnlinkAccountRequest {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct UnlinkAccountResponse {
    pub success: bool,
}

pub async fn unlink_account(
    State(state): State<AppState>,
    auth: tranquil_pds::auth::Auth<tranquil_pds::auth::AccountControl<tranquil_pds::auth::Active>>,
    Json(input): Json<UnlinkAccountRequest>,
) -> Result<Json<UnlinkAccountResponse>, ApiError> {
    let _rate_limit = check_user_rate_limit_with_message::<SsoUnlinkLimit>(
        &state,
        auth.did.as_str(),
        "Too many unlink attempts. Please try again later.",
    )
    .await?;

    let id = uuid::Uuid::parse_str(&input.id).map_err(|_| ApiError::InvalidId)?;

    let has_password = state
        .repos
        .user
        .has_password_by_did(&auth.did)
        .await?
        .unwrap_or(false);

    let passkeys = state.repos.user.get_passkeys_for_user(&auth.did).await?;
    let has_passkeys = !passkeys.is_empty();

    if !has_password && !has_passkeys {
        let identities = state
            .repos
            .sso
            .get_external_identities_by_did(&auth.did)
            .await?;

        if identities.len() <= 1 {
            return Err(ApiError::InvalidRequest(
                "Cannot unlink your only login method. Add a password or passkey first."
                    .to_string(),
            ));
        }
    }

    let deleted = state
        .repos
        .sso
        .delete_external_identity(id, &auth.did)
        .await?;

    if !deleted {
        return Err(ApiError::SsoLinkNotFound);
    }

    tracing::info!(did = %auth.did, identity_id = %id, "SSO account unlinked");

    Ok(Json(UnlinkAccountResponse { success: true }))
}

#[derive(Debug, Deserialize)]
pub struct PendingRegistrationQuery {
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct PendingRegistrationResponse {
    pub request_uri: String,
    pub provider: SsoProviderType,
    pub provider_user_id: String,
    pub provider_username: Option<String>,
    pub provider_email: Option<String>,
    pub provider_email_verified: bool,
}

pub async fn get_pending_registration(
    State(state): State<AppState>,
    _rate_limit: RateLimited<SsoCallbackLimit>,
    Query(query): Query<PendingRegistrationQuery>,
) -> Result<Json<PendingRegistrationResponse>, ApiError> {
    if query.token.len() > 100 {
        return Err(ApiError::InvalidRequest("Invalid token".into()));
    }

    let pending = state
        .repos
        .sso
        .get_pending_registration(&query.token)
        .await?
        .ok_or(ApiError::SsoSessionExpired)?;

    Ok(Json(PendingRegistrationResponse {
        request_uri: pending.request_uri,
        provider: pending.provider,
        provider_user_id: pending.provider_user_id.into_inner(),
        provider_username: pending.provider_username.map(|u| u.into_inner()),
        provider_email: pending.provider_email.map(|e| e.into_inner()),
        provider_email_verified: pending.provider_email_verified,
    }))
}

#[derive(Debug, Deserialize)]
pub struct CheckHandleQuery {
    pub handle: String,
    pub domain: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CheckHandleResponse {
    pub available: bool,
    pub reason: Option<String>,
}

pub async fn check_handle_available(
    State(state): State<AppState>,
    Query(query): Query<CheckHandleQuery>,
) -> Result<Json<CheckHandleResponse>, ApiError> {
    if query.handle.len() > 100 {
        return Ok(Json(CheckHandleResponse {
            available: false,
            reason: Some("Handle too long".into()),
        }));
    }

    let validated = match tranquil_pds::api::validation::validate_short_handle(&query.handle) {
        Ok(h) => h,
        Err(e) => {
            return Ok(Json(CheckHandleResponse {
                available: false,
                reason: Some(e.to_string()),
            }));
        }
    };

    let available_domains = tranquil_pds::handle::ServiceDomains::for_user_handles();
    if let Some(d) = &query.domain
        && !available_domains.contains(d.as_str())
    {
        return Err(ApiError::InvalidRequest("Unknown user domain".into()));
    }
    let domain = query
        .domain
        .as_deref()
        .unwrap_or_else(|| available_domains.primary().as_str());
    let full_handle = format!("{}.{}", validated, domain);
    let handle: tranquil_pds::types::Handle = match full_handle.parse() {
        Ok(h) => h,
        Err(_) => return Err(ApiError::InvalidHandle(None)),
    };

    let db_available = state
        .repos
        .user
        .check_handle_available_for_new_account(&handle)
        .await
        .unwrap_or(false);

    if !db_available {
        return Ok(Json(CheckHandleResponse {
            available: false,
            reason: Some("Handle is already taken".into()),
        }));
    }

    Ok(Json(CheckHandleResponse {
        available: true,
        reason: None,
    }))
}

#[derive(Debug, Deserialize)]
pub struct CompleteRegistrationInput {
    pub token: String,
    pub handle: String,
    pub email: Option<String>,
    pub invite_code: Option<String>,
    pub verification_channel: Option<tranquil_db_traits::CommsChannel>,
    pub discord_username: Option<String>,
    pub telegram_username: Option<String>,
    pub signal_username: Option<String>,
    pub did_type: Option<String>,
    pub did: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompleteRegistrationResponse {
    pub did: tranquil_pds::types::Did,
    pub handle: tranquil_pds::types::Handle,
    pub redirect_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_jwt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_jwt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_password_name: Option<String>,
}

pub async fn complete_registration(
    State(state): State<AppState>,
    rate_limit: RateLimited<AccountCreationLimit>,
    Json(input): Json<CompleteRegistrationInput>,
) -> Result<Json<CompleteRegistrationResponse>, ApiError> {
    let client_ip = rate_limit.client_ip();
    use jacquard_common::types::{integer::LimitedU32, string::Tid};
    use jacquard_repo::{mst::Mst, storage::BlockStore};
    use k256::ecdsa::SigningKey;
    use rand::rngs::OsRng;
    use serde_json::json;
    use std::sync::Arc;

    if input.token.len() > 100 {
        return Err(ApiError::InvalidRequest("Invalid token".into()));
    }

    if input.handle.len() > 100 {
        return Err(ApiError::InvalidHandle(None));
    }

    let pending_preview = state
        .repos
        .sso
        .get_pending_registration(&input.token)
        .await?
        .ok_or(ApiError::SsoSessionExpired)?;

    let cfg = tranquil_config::get();
    let hostname = &cfg.server.hostname;
    let available_domains = tranquil_pds::handle::ServiceDomains::for_user_handles();

    let split = available_domains.split_handle(&input.handle);

    let handle: tranquil_pds::types::Handle = if !input.handle.contains('.') || split.is_some() {
        let handle_to_validate = match split {
            Some((_domain, short)) => short,
            None => input.handle.as_str(),
        };
        match tranquil_pds::api::validation::validate_short_handle(handle_to_validate) {
            Ok(h) => format!(
                "{}.{}",
                h,
                split
                    .map(|(d, _)| d)
                    .unwrap_or_else(|| available_domains.primary())
            )
            .parse()
            .map_err(|_| ApiError::InvalidHandle(None))?,
            Err(_) => return Err(ApiError::InvalidHandle(None)),
        }
    } else {
        match tranquil_pds::api::validation::validate_full_domain_handle(&input.handle) {
            Ok(h) => h,
            Err(_) => return Err(ApiError::InvalidHandle(None)),
        }
    };

    let verification_channel = input
        .verification_channel
        .unwrap_or(tranquil_db_traits::CommsChannel::Email);
    let effective_email = input
        .email
        .clone()
        .or_else(|| {
            pending_preview
                .provider_email
                .clone()
                .map(|e| e.into_inner())
        })
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    let target = tranquil_accounts::verification::extract_verification_recipient(
        verification_channel,
        &tranquil_accounts::verification::ChannelInput {
            email: effective_email.as_deref(),
            discord_username: input.discord_username.as_deref(),
            telegram_username: input.telegram_username.as_deref(),
            signal_username: input.signal_username.as_deref(),
        },
    )?;

    let email = input
        .email
        .clone()
        .or_else(|| {
            pending_preview
                .provider_email
                .clone()
                .map(|e| e.into_inner())
        })
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());

    if let Some(e) = &email
        && tranquil_types::EmailAddress::new(e).is_err()
    {
        return Err(ApiError::InvalidEmail);
    }

    let invite_registration =
        check_registration_invite(&state, input.invite_code.as_deref()).await?;

    let reserved = state
        .repos
        .user
        .reserve_handle(&handle, client_ip)
        .await
        .unwrap_or(false);

    if !reserved {
        return Err(ApiError::HandleNotAvailable(None));
    }

    let secret_key = k256::SecretKey::random(&mut OsRng);
    let secret_key_bytes = secret_key.to_bytes().to_vec();
    let signing_key = match SigningKey::from_slice(&secret_key_bytes) {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("Error creating signing key: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    };

    let pds_endpoint = format!("https://{}", hostname);
    let did_type = input.did_type.as_deref().unwrap_or("plc");

    let did: tranquil_pds::types::Did = match did_type {
        "web" => {
            if !tranquil_pds::util::is_self_hosted_did_web_enabled() {
                return Err(ApiError::SelfHostedDidWebDisabled);
            }
            let encoded_handle = handle.replace(':', "%3A");
            let self_hosted_did =
                tranquil_pds::types::Did::new(format!("did:web:{}", encoded_handle)).map_err(
                    |_| ApiError::InvalidHandle(Some("Handle is not a valid did:web".into())),
                )?;
            tracing::info!(did = %self_hosted_did, "Creating self-hosted did:web SSO account");
            self_hosted_did
        }
        "web-external" => {
            let d = match &input.did {
                Some(d) if !d.trim().is_empty() => d.trim(),
                _ => {
                    return Err(ApiError::InvalidRequest(
                        "External did:web requires the 'did' field to be provided".into(),
                    ));
                }
            };
            if !d.starts_with("did:web:") {
                return Err(ApiError::InvalidDid(
                    "External DID must be a did:web".into(),
                ));
            }
            tracing::info!(did = %d, "Creating external did:web SSO account");
            d.parse()
                .map_err(|_| ApiError::InvalidDid("Invalid DID format".into()))?
        }
        _ => {
            let genesis_result = match tranquil_pds::plc::create_genesis_operation(
                &signing_key,
                tranquil_config::get().secrets.plc_rotation_key.as_deref(),
                &handle,
                &pds_endpoint,
            ) {
                Ok(r) => r,
                Err(e) => {
                    tracing::error!("Error creating PLC genesis operation: {:?}", e);
                    return Err(ApiError::InternalError(Some(
                        "Failed to create PLC operation".into(),
                    )));
                }
            };

            let plc_client =
                tranquil_pds::plc::PlcClient::with_cache(None, Some(state.cache.clone()));
            if let Err(e) = plc_client
                .send_operation(&genesis_result.did, &genesis_result.signed_operation)
                .await
            {
                tracing::error!("Failed to submit PLC genesis operation: {:?}", e);
                return Err(ApiError::UpstreamErrorMsg(format!(
                    "Failed to register DID with PLC directory: {}",
                    e
                )));
            }
            genesis_result.did
        }
    };
    tracing::info!(did = %did, handle = %handle, provider = %pending_preview.provider.as_str(), "Created DID for SSO account");

    let encrypted_key_bytes = match tranquil_pds::config::encrypt_key(&secret_key_bytes) {
        Ok(bytes) => bytes,
        Err(e) => {
            tracing::error!("Error encrypting signing key: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    };

    let mst = Mst::new(Arc::new(state.block_store.clone()));
    let mst_root = match mst.persist().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Error persisting MST: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    };

    let rev = Tid::now(LimitedU32::MIN);
    let (commit_bytes, _sig) = match tranquil_pds::repo_ops::create_signed_commit(
        &did,
        mst_root,
        &rev,
        None,
        &signing_key,
    ) {
        Ok(result) => result,
        Err(e) => {
            tracing::error!("Error creating genesis commit: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    };

    let commit_cid: cid::Cid = match state.block_store.put(&commit_bytes).await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Error saving genesis commit: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    };

    let genesis_block_cids = vec![mst_root.to_bytes(), commit_cid.to_bytes()];

    let birthdate_pref = if tranquil_config::get().server.age_assurance_override {
        Some(json!({
            "$type": "app.bsky.actor.defs#personalDetailsPref",
            "birthDate": "1998-05-06T00:00:00.000Z"
        }))
    } else {
        None
    };

    let create_input = tranquil_db_traits::CreateSsoAccountInput {
        handle: handle.clone(),
        email: email.clone(),
        did: did.clone(),
        preferred_comms_channel: verification_channel,
        discord_username: input
            .discord_username
            .clone()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty()),
        telegram_username: input
            .telegram_username
            .clone()
            .map(|s| s.trim().trim_start_matches('@').to_string())
            .filter(|s| !s.is_empty()),
        signal_username: input
            .signal_username
            .clone()
            .map(|s| s.trim().trim_start_matches('@').to_lowercase())
            .filter(|s| !s.is_empty()),
        encrypted_key_bytes: encrypted_key_bytes.clone(),
        encryption_version: tranquil_pds::config::ENCRYPTION_VERSION,
        commit_cid: tranquil_types::CidLink::from_cid(&commit_cid),
        repo_rev: tranquil_types::Tid::from(rev.clone()),
        genesis_block_cids,
        invite_code: invite_registration.into_invite_code(),
        birthdate_pref,
        sso_provider: pending_preview.provider,
        sso_provider_user_id: pending_preview.provider_user_id.clone().into_inner(),
        sso_provider_username: pending_preview
            .provider_username
            .clone()
            .map(|u| u.into_inner()),
        sso_provider_email: pending_preview
            .provider_email
            .clone()
            .map(|e| e.into_inner()),
        sso_provider_email_verified: pending_preview.provider_email_verified,
        pending_registration_token: input.token.clone(),
    };

    let create_result = match state.repos.user.create_sso_account(&create_input).await {
        Ok(r) => r,
        Err(tranquil_db_traits::CreateAccountError::HandleTaken) => {
            return Err(ApiError::HandleNotAvailable(None));
        }
        Err(tranquil_db_traits::CreateAccountError::EmailTaken) => {
            return Err(ApiError::EmailTaken);
        }
        Err(tranquil_db_traits::CreateAccountError::InvalidToken) => {
            return Err(ApiError::SsoSessionExpired);
        }
        Err(tranquil_db_traits::CreateAccountError::InviteCodeUnavailable) => {
            return Err(ApiError::InvalidInviteCode);
        }
        Err(e) => {
            tracing::error!("Error creating SSO account: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    };

    let _ = state.repos.user.release_handle_reservation(&handle).await;

    if let Err(e) =
        tranquil_pds::repo_ops::sequence_identity_event(&state, &did, Some(&handle)).await
    {
        tracing::warn!("Failed to sequence identity event for {}: {}", did, e);
    }
    if let Err(e) = tranquil_pds::repo_ops::sequence_account_event(
        &state,
        &did,
        tranquil_db_traits::AccountStatus::Active,
    )
    .await
    {
        tracing::warn!("Failed to sequence account event for {}: {}", did, e);
    }

    #[cfg(feature = "bsky")]
    {
        let profile_record = json!({
            "$type": "app.bsky.actor.profile",
            "displayName": handle.as_str()
        });
        if let Err(e) = tranquil_pds::repo_ops::create_record_internal(
            &state,
            &did,
            &tranquil_pds::types::PROFILE_COLLECTION,
            &tranquil_pds::types::PROFILE_RKEY,
            &profile_record,
        )
        .await
        {
            tracing::warn!("Failed to create default profile for {}: {}", did, e);
        };
    }

    let app_password = generate_app_password();
    let app_password_name = "bsky.app".to_string();
    let app_password_hash = tranquil_accounts::credentials::hash_or_internal_error(&app_password)?;

    let app_password_data = tranquil_db_traits::AppPasswordCreate {
        user_id: create_result.user_id,
        name: app_password_name.clone(),
        password_hash: app_password_hash,
        privilege: tranquil_db_traits::AppPasswordPrivilege::Standard,
        scopes: None,
        created_by_controller_did: None,
    };
    if let Err(e) = state
        .repos
        .session
        .create_app_password(&app_password_data)
        .await
    {
        tracing::warn!("Failed to create initial app password: {:?}", e);
    }

    let is_standalone = pending_preview.request_uri == "standalone";

    if !is_standalone {
        let request_id = RequestId::new(pending_preview.request_uri.clone());
        if let Err(e) = state
            .repos
            .oauth
            .set_authorization_did(&request_id, &did, None, AuthStage::Complete)
            .await
        {
            tracing::error!("Failed to set authorization DID: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    }

    tracing::info!(
        did = %did,
        handle = %handle,
        provider = %pending_preview.provider.as_str(),
        provider_user_id = %pending_preview.provider_user_id,
        standalone = %is_standalone,
        "SSO registration completed successfully"
    );

    let user_id = state.repos.user.get_id_by_did(&did).await.unwrap_or(None);

    let channel_auto_verified = verification_channel == tranquil_db_traits::CommsChannel::Email
        && pending_preview.provider_email_verified
        && pending_preview.provider_email.as_ref().map(|e| e.as_str()) == email.as_deref();

    if channel_auto_verified {
        let _ = state
            .repos
            .user
            .set_channel_verified(&did, tranquil_db_traits::CommsChannel::Email)
            .await;
        tracing::info!(did = %did, "Auto-verified email from SSO provider");

        if is_standalone {
            let key_bytes = match tranquil_pds::config::decrypt_key(
                &encrypted_key_bytes,
                Some(tranquil_pds::config::ENCRYPTION_VERSION),
            ) {
                Ok(k) => k,
                Err(e) => {
                    tracing::error!("Failed to decrypt user key: {:?}", e);
                    return Err(ApiError::InternalError(None));
                }
            };

            let access_meta =
                match tranquil_pds::auth::create_access_token_with_metadata(&did, &key_bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!("Failed to create access token: {:?}", e);
                        return Err(ApiError::InternalError(None));
                    }
                };
            let refresh_meta =
                match tranquil_pds::auth::create_refresh_token_with_metadata(&did, &key_bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        tracing::error!("Failed to create refresh token: {:?}", e);
                        return Err(ApiError::InternalError(None));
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
                scope: Some("transition:generic transition:chat.bsky".to_string()),
                controller_did: None,
                app_password_name: None,
            };
            if let Err(e) = state.repos.session.create_session(&session_data).await {
                tracing::error!("Failed to insert session: {:?}", e);
                return Err(ApiError::InternalError(None));
            }

            let hostname = &tranquil_config::get().server.hostname;
            if let Err(e) = tranquil_pds::comms::comms_repo::enqueue_notice(
                state.repos.user.as_ref(),
                state.repos.infra.as_ref(),
                user_id.unwrap_or(uuid::Uuid::nil()),
                tranquil_pds::comms::Notice::Welcome,
                hostname,
            )
            .await
            {
                tracing::warn!("Failed to enqueue welcome notification: {:?}", e);
            }

            return Ok(Json(CompleteRegistrationResponse {
                did,
                handle,
                redirect_url: "/app/dashboard".to_string(),
                access_jwt: Some(access_meta.token),
                refresh_jwt: Some(refresh_meta.token),
                app_password: Some(app_password.into_inner()),
                app_password_name: Some(app_password_name),
            }));
        }

        return Ok(Json(CompleteRegistrationResponse {
            did,
            handle,
            redirect_url: format!(
                "/app/oauth/consent?request_uri={}",
                urlencoding::encode(&pending_preview.request_uri)
            ),
            access_jwt: None,
            refresh_jwt: None,
            app_password: Some(app_password.into_inner()),
            app_password_name: Some(app_password_name),
        }));
    }

    if let Some(uid) = user_id {
        let verification_token = tranquil_pds::auth::verification_token::generate_signup_token(
            &did,
            verification_channel,
            target.identifier_str(),
        );
        let formatted_token =
            tranquil_pds::auth::verification_token::format_token_for_display(&verification_token);
        if let Err(e) = tranquil_pds::comms::comms_repo::enqueue_signup_verification(
            state.repos.user.as_ref(),
            state.repos.infra.as_ref(),
            uid,
            &target,
            &formatted_token,
            hostname,
        )
        .await
        {
            tracing::warn!("Failed to enqueue signup verification: {:?}", e);
        }
    }

    let redirect_url = if is_standalone {
        format!("/app/verify?did={}", urlencoding::encode(&did))
    } else {
        format!(
            "/app/verify?did={}&request_uri={}",
            urlencoding::encode(&did),
            urlencoding::encode(&pending_preview.request_uri)
        )
    };

    Ok(Json(CompleteRegistrationResponse {
        did,
        handle,
        redirect_url,
        access_jwt: None,
        refresh_jwt: None,
        app_password: Some(app_password.into_inner()),
        app_password_name: Some(app_password_name),
    }))
}
