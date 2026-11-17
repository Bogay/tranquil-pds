use axum::{
    Json,
    extract::State,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use tranquil_pds::api::SuccessResponse;
use tranquil_pds::api::error::ApiError;

use tranquil_db_traits::CommsChannel;
use tranquil_pds::state::AppState;

use tranquil_accounts::verification::{VerifyTokenInput, VerifyTokenOutput};

pub async fn verify_token(
    State(state): State<AppState>,
    Json(input): Json<VerifyTokenInput>,
) -> Result<Json<VerifyTokenOutput>, ApiError> {
    tranquil_accounts::verification::verify_token(&state, input)
        .await
        .map(Json)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmChannelVerificationInput {
    pub channel: CommsChannel,
    pub identifier: String,
    pub code: String,
}

pub async fn confirm_channel_verification(
    State(state): State<AppState>,
    Json(input): Json<ConfirmChannelVerificationInput>,
) -> Response {
    let token_input = VerifyTokenInput {
        token: input.code,
        identifier: input.identifier,
    };

    match tranquil_accounts::verification::verify_token(&state, token_input).await {
        Ok(_output) => SuccessResponse::ok().into_response(),
        Err(e) => e.into_response(),
    }
}
