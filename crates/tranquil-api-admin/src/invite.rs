use axum::{
    Json,
    extract::{Query, State},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::error;
use tranquil_db_traits::{InviteCodeInfo, InviteCodeSortOrder, InviteCodeUse};
use tranquil_pds::api::EmptyResponse;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::api::invite::InviteCodeView;
use tranquil_pds::auth::{Admin, Auth};
use tranquil_pds::state::AppState;
use tranquil_types::{Did, InviteCode};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DisableInviteCodesInput {
    pub codes: Option<Vec<InviteCode>>,
    pub accounts: Option<Vec<Did>>,
}

pub async fn disable_invite_codes(
    State(state): State<AppState>,
    _auth: Auth<Admin>,
    Json(input): Json<DisableInviteCodesInput>,
) -> Result<Json<EmptyResponse>, ApiError> {
    if let Some(codes) = &input.codes
        && let Err(e) = state.repos.infra.disable_invite_codes_by_code(codes).await
    {
        error!("DB error disabling invite codes: {:?}", e);
    }
    if let Some(accounts) = &input.accounts
        && let Err(e) = state
            .repos
            .infra
            .disable_invite_codes_by_account(accounts)
            .await
    {
        error!("DB error disabling invite codes by account: {:?}", e);
    }
    Ok(Json(EmptyResponse {}))
}

#[derive(Deserialize)]
pub struct GetInviteCodesParams {
    pub sort: Option<String>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

#[derive(Serialize)]
pub struct GetInviteCodesOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cursor: Option<InviteCode>,
    pub codes: Vec<InviteCodeView>,
}

pub async fn get_invite_codes(
    State(state): State<AppState>,
    _auth: Auth<Admin>,
    Query(params): Query<GetInviteCodesParams>,
) -> Result<Json<GetInviteCodesOutput>, ApiError> {
    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let sort_order = match params.sort.as_deref() {
        Some("usage") => InviteCodeSortOrder::Usage,
        _ => InviteCodeSortOrder::Recent,
    };

    let codes_rows = state
        .repos
        .infra
        .list_invite_codes(params.cursor.as_deref(), limit, sort_order)
        .await
        .log_db_err("fetching invite codes")?;

    let next_cursor = (codes_rows.len() == usize::try_from(limit).unwrap_or(0))
        .then(|| codes_rows.last().map(|r| r.code.clone()))
        .flatten();
    let user_ids: Vec<uuid::Uuid> = codes_rows
        .iter()
        .filter_map(|r| r.created_by_user)
        .collect();
    let code_values: Vec<InviteCode> = codes_rows.iter().map(|r| r.code.clone()).collect();

    let creator_dids: HashMap<uuid::Uuid, Did> = state
        .repos
        .infra
        .get_user_dids_by_ids(&user_ids)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect();

    let uses_by_code = if code_values.is_empty() {
        HashMap::new()
    } else {
        group_invite_uses_by_code(
            state
                .repos
                .infra
                .get_invite_code_uses_batch(&code_values)
                .await
                .unwrap_or_default(),
        )
    };

    let codes: Vec<InviteCodeView> = codes_rows
        .into_iter()
        .map(|r| {
            let uses = uses_by_code.get(&r.code).cloned().unwrap_or_default();
            let info = InviteCodeInfo {
                state: r.state(),
                created_by: r
                    .created_by_user
                    .and_then(|id| creator_dids.get(&id).cloned()),
                code: r.code,
                available_uses: r.available_uses,
                for_account: r.for_account,
                created_at: r.created_at,
            };
            InviteCodeView::new(info, uses)
        })
        .collect();

    Ok(Json(GetInviteCodesOutput {
        cursor: next_cursor,
        codes,
    }))
}

#[derive(Deserialize)]
pub struct DisableAccountInvitesInput {
    pub account: String,
}

pub async fn disable_account_invites(
    State(state): State<AppState>,
    _auth: Auth<Admin>,
    Json(input): Json<DisableAccountInvitesInput>,
) -> Result<Json<EmptyResponse>, ApiError> {
    let account = input.account.trim();
    if account.is_empty() {
        return Err(ApiError::InvalidRequest("account is required".into()));
    }
    let account_did: Did = account
        .parse()
        .map_err(|_| ApiError::InvalidDid("Invalid DID format".into()))?;

    match state
        .repos
        .user
        .set_invites_disabled(&account_did, true)
        .await
    {
        Ok(true) => Ok(Json(EmptyResponse {})),
        Ok(false) => Err(ApiError::AccountNotFound),
        Err(e) => {
            error!("DB error disabling account invites: {:?}", e);
            Err(ApiError::InternalError(None))
        }
    }
}

#[derive(Deserialize)]
pub struct EnableAccountInvitesInput {
    pub account: String,
}

pub async fn enable_account_invites(
    State(state): State<AppState>,
    _auth: Auth<Admin>,
    Json(input): Json<EnableAccountInvitesInput>,
) -> Result<Json<EmptyResponse>, ApiError> {
    let account = input.account.trim();
    if account.is_empty() {
        return Err(ApiError::InvalidRequest("account is required".into()));
    }
    let account_did: Did = account
        .parse()
        .map_err(|_| ApiError::InvalidDid("Invalid DID format".into()))?;

    match state
        .repos
        .user
        .set_invites_disabled(&account_did, false)
        .await
    {
        Ok(true) => Ok(Json(EmptyResponse {})),
        Ok(false) => Err(ApiError::AccountNotFound),
        Err(e) => {
            error!("DB error enabling account invites: {:?}", e);
            Err(ApiError::InternalError(None))
        }
    }
}

pub(crate) fn group_invite_uses_by_code(
    uses: Vec<InviteCodeUse>,
) -> HashMap<InviteCode, Vec<InviteCodeUse>> {
    uses.into_iter().fold(HashMap::new(), |mut acc, u| {
        acc.entry(u.code.clone()).or_default().push(u);
        acc
    })
}
