use axum::{Json, extract::State};
use serde::{Deserialize, Serialize};
use tracing::error;
use tranquil_pds::api::ApiError;
use tranquil_pds::api::error::DbResultExt;
use tranquil_pds::api::invite::{InviteCodeView, UseCount};
use tranquil_pds::auth::{Admin, Auth, NotTakendown};
use tranquil_pds::state::AppState;
use tranquil_pds::types::Did;
use tranquil_pds::util::gen_invite_code;
use tranquil_types::InviteCode as InviteCodeValue;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteCodeInput {
    pub use_count: i32,
    pub for_account: Option<String>,
}

#[derive(Serialize)]
pub struct CreateInviteCodeOutput {
    pub code: InviteCodeValue,
}

async fn caller_user_id(state: &AppState, did: &Did) -> Result<uuid::Uuid, ApiError> {
    state
        .repos
        .user
        .get_id_by_did(did)
        .await
        .log_db_err("looking up admin account")?
        .ok_or_else(|| {
            error!("admin {did} doesn't have an account on this PDS");
            ApiError::InternalError(None)
        })
}

pub async fn create_invite_code(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Json(input): Json<CreateInviteCodeInput>,
) -> Result<Json<CreateInviteCodeOutput>, ApiError> {
    let use_count = UseCount::parse(input.use_count)?;

    let for_account: Did = match &input.for_account {
        Some(acct) => acct
            .parse()
            .map_err(|_| ApiError::InvalidDid("Invalid DID format".into()))?,
        None => auth.did.clone(),
    };
    let code = gen_invite_code();
    let creator = caller_user_id(&state, &auth.did).await?;

    match state
        .repos
        .infra
        .create_invite_code(&code, use_count.get(), creator, &for_account)
        .await
    {
        Ok(true) => Ok(Json(CreateInviteCodeOutput { code })),
        Ok(false) => {
            error!("Invite code already exists");
            Err(ApiError::InternalError(None))
        }
        Err(e) => {
            error!("DB error creating invite code: {:?}", e);
            Err(ApiError::InternalError(None))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteCodesInput {
    pub code_count: Option<i32>,
    pub use_count: i32,
    pub for_accounts: Option<Vec<String>>,
}

#[derive(Serialize)]
pub struct CreateInviteCodesOutput {
    pub codes: Vec<AccountCodes>,
}

#[derive(Serialize)]
pub struct AccountCodes {
    pub account: Did,
    pub codes: Vec<InviteCodeValue>,
}

pub async fn create_invite_codes(
    State(state): State<AppState>,
    auth: Auth<Admin>,
    Json(input): Json<CreateInviteCodesInput>,
) -> Result<Json<CreateInviteCodesOutput>, ApiError> {
    let use_count = UseCount::parse(input.use_count)?;

    let code_count = input.code_count.unwrap_or(1).max(1);
    let for_accounts: Vec<Did> = match &input.for_accounts {
        Some(accounts) if !accounts.is_empty() => accounts
            .iter()
            .map(|a| a.parse())
            .collect::<Result<Vec<Did>, _>>()
            .map_err(|_| ApiError::InvalidDid("Invalid DID format".into()))?,
        _ => vec![auth.did.clone()],
    };

    let admin_user_id = caller_user_id(&state, &auth.did).await?;

    let result = futures::future::try_join_all(for_accounts.into_iter().map(|account| {
        let infra_repo = state.repos.infra.clone();
        async move {
            let codes: Vec<InviteCodeValue> = (0..code_count).map(|_| gen_invite_code()).collect();
            infra_repo
                .create_invite_codes_batch(&codes, use_count.get(), admin_user_id, &account)
                .await
                .map(|_| AccountCodes { account, codes })
        }
    }))
    .await;

    match result {
        Ok(result_codes) => Ok(Json(CreateInviteCodesOutput {
            codes: result_codes,
        })),
        Err(e) => {
            error!("DB error creating invite codes: {:?}", e);
            Err(ApiError::InternalError(None))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetAccountInviteCodesParams {
    pub include_used: Option<bool>,
    pub create_available: Option<bool>,
}

#[derive(Serialize)]
pub struct GetAccountInviteCodesOutput {
    pub codes: Vec<InviteCodeView>,
}

pub async fn get_account_invite_codes(
    State(state): State<AppState>,
    auth: Auth<NotTakendown>,
    axum::extract::Query(params): axum::extract::Query<GetAccountInviteCodesParams>,
) -> Result<Json<GetAccountInviteCodesOutput>, ApiError> {
    let include_used = params.include_used.unwrap_or(true);

    let codes_info = state
        .repos
        .infra
        .get_invite_codes_for_account(&auth.did)
        .await
        .log_db_err("fetching invite codes")?;

    let filtered_codes = codes_info
        .into_iter()
        .filter(|info| info.state.is_active() && (include_used || info.available_uses > 0));

    let codes = futures::future::try_join_all(filtered_codes.map(|info| {
        let infra_repo = state.repos.infra.clone();
        async move {
            let uses = infra_repo
                .get_invite_code_uses(&info.code)
                .await
                .log_db_err("fetching invite code uses")?;
            Ok::<_, ApiError>(InviteCodeView::new(info, uses))
        }
    }))
    .await?;
    Ok(Json(GetAccountInviteCodesOutput { codes }))
}
