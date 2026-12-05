use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use tracing::{error, info};
use tranquil_accounts::provision::generate_kem_key;
use tranquil_pds::api::error::ApiError;
use tranquil_pds::rate_limit::{KemKeyReservationLimit, RateLimited};
use tranquil_pds::state::AppState;
use tranquil_pds::types::Did;

#[derive(Deserialize)]
pub struct ReserveKemKeyInput {
    pub did: Option<tranquil_pds::types::Did>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReserveKemKeyOutput {
    pub kem_key: Did,
}

pub async fn reserve_kem_key(
    State(state): State<AppState>,
    _rate_limit: RateLimited<KemKeyReservationLimit>,
    Json(input): Json<ReserveKemKeyInput>,
) -> Response {
    match generate_kem_key() {
        Ok(kem_key_result) => {
            let did = Did::new(kem_key_result.public_key.as_str())
                .expect("did:key with a multibase-encoded p256 key is a valid DID");

            let expires_at = Utc::now() + Duration::hours(24);
            match state
                .repos
                .infra
                .reserve_kem_key(
                    input.did.as_ref(),
                    &did,
                    &kem_key_result.key.key_bytes,
                    expires_at,
                    kem_key_result.key.encryption_version,
                )
                .await
            {
                Ok(key_id) => {
                    info!("Reserved kem key {} for did {:?}", key_id, input.did);
                    (StatusCode::OK, Json(ReserveKemKeyOutput { kem_key: did })).into_response()
                }
                Err(e) => {
                    error!("DB error in reserve_kem_key: {:?}", e);
                    ApiError::InternalError(None).into_response()
                }
            }
        }
        Err(e) => e.into_response(),
    }
}
