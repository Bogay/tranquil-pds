use axum::{Json, extract::State};
use chrono::Utc;
use tracing::{error, info, warn};
use tranquil_pds::api::EmptyResponse;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::auth::{Auth, Permissive};
use tranquil_pds::state::AppState;

pub async fn request_plc_operation_signature(
    State(state): State<AppState>,
    auth: Auth<Permissive>,
) -> Result<Json<EmptyResponse>, ApiError> {
    auth.check_identity_scope(tranquil_pds::oauth::scopes::IdentityAttr::Any)?;
    let user = state
        .repos
        .user
        .get_by_did(&auth.did)
        .await
        .log_db_err("fetching user id")?
        .ok_or(ApiError::AccountNotFound)?;
    let user_id = user.id;
    let _ = state.repos.infra.delete_plc_tokens_for_user(user_id).await;
    let display_token = tranquil_pds::util::generate_token_code();
    let stored_token = tranquil_pds::util::normalize_token_code(&display_token);
    const PLC_TOKEN_TTL: std::time::Duration = std::time::Duration::from_secs(600);
    let expires_at =
        Utc::now() + chrono::Duration::from_std(PLC_TOKEN_TTL).expect("ten-minute TTL fits chrono");
    state
        .repos
        .infra
        .insert_plc_token(user_id, &stored_token, expires_at)
        .await
        .log_db_err("creating PLC token")?;

    let hostname = &tranquil_config::get().server.hostname;
    match tranquil_pds::comms::comms_repo::enqueue_notice(
        state.repos.user.as_ref(),
        state.repos.infra.as_ref(),
        user_id,
        tranquil_pds::comms::Notice::PlcOperation {
            token: &display_token,
            valid_for: PLC_TOKEN_TTL,
        },
        hostname,
    )
    .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            warn!(
                did = %auth.did,
                "a PLC operation code was requested, however this account hasn't got any verified notification channel"
            );
            return Err(ApiError::InvalidRequest(
                "We couldn't deliver the PLC operation code to your notification channels. Please contact the PDS owner."
                    .into(),
            ));
        }
        Err(e) => {
            error!("Failed to enqueue a PLC operation notification: {:?}", e);
            return Err(ApiError::InternalError(None));
        }
    }
    info!("PLC operation signature requested for user {}", auth.did);
    Ok(Json(EmptyResponse {}))
}
