use std::collections::{BTreeMap, BTreeSet};

use axum::{Json, extract::State, http::HeaderMap};
use serde::{Deserialize, Serialize};
use tracing::info;
use tranquil_pds::api::SuccessResponse;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::auth::{Active, Auth, ManageSessions, Requires};
use tranquil_pds::state::AppState;
use tranquil_types::ClientId;

use crate::session::{SessionInfo, extract_client_name, oauth_session_info};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedApp {
    pub client_id: ClientId,
    pub client_name: String,
    pub remembered_scopes: Vec<String>,
    pub sessions: Vec<SessionInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListConnectedAppsOutput {
    pub apps: Vec<ConnectedApp>,
}

pub async fn list_connected_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    auth: Auth<Requires<ManageSessions, Active>>,
) -> Result<Json<ListConnectedAppsOutput>, ApiError> {
    let current_jti = tranquil_pds::auth::extract_jti_from_headers(&headers);
    let current_oauth_jti = current_jti.as_deref().filter(|_| auth.is_oauth());

    let preferences = state
        .repos
        .oauth
        .list_scope_preferences_by_did(&auth.did)
        .await
        .log_db_err("fetching scope preferences")?;

    let mut oauth_rows = state
        .repos
        .oauth
        .list_sessions_by_did(&auth.did)
        .await
        .log_db_err("fetching OAuth sessions")?;
    oauth_rows.sort_by_key(|row| std::cmp::Reverse(row.created_at));

    let scopes_by_client = preferences.into_iter().filter(|pref| pref.granted).fold(
        BTreeMap::<ClientId, Vec<String>>::new(),
        |mut acc, pref| {
            acc.entry(pref.client_id)
                .or_default()
                .push(pref.scope.to_string());
            acc
        },
    );
    let sessions_by_client = oauth_rows.into_iter().fold(
        BTreeMap::<ClientId, Vec<SessionInfo>>::new(),
        |mut acc, row| {
            let client_id = row.client_id.clone();
            acc.entry(client_id)
                .or_default()
                .push(oauth_session_info(row, current_oauth_jti));
            acc
        },
    );

    let client_ids: BTreeSet<&ClientId> = scopes_by_client
        .keys()
        .chain(sessions_by_client.keys())
        .collect();
    let apps = client_ids
        .into_iter()
        .map(|client_id| ConnectedApp {
            client_id: client_id.clone(),
            client_name: extract_client_name(client_id),
            remembered_scopes: scopes_by_client.get(client_id).cloned().unwrap_or_default(),
            sessions: sessions_by_client
                .get(client_id)
                .cloned()
                .unwrap_or_default(),
        })
        .collect();

    Ok(Json(ListConnectedAppsOutput { apps }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeAppChoicesInput {
    pub client_id: ClientId,
}

pub async fn revoke_app_choices(
    State(state): State<AppState>,
    auth: Auth<Requires<ManageSessions, Active>>,
    Json(input): Json<RevokeAppChoicesInput>,
) -> Result<Json<SuccessResponse>, ApiError> {
    state
        .repos
        .oauth
        .delete_scope_preferences(&auth.did, &input.client_id)
        .await
        .log_db_err("deleting scope preferences")?;

    info!(did = %&auth.did, client_id = %input.client_id, "Remembered app choices revoked");
    Ok(Json(SuccessResponse { success: true }))
}
