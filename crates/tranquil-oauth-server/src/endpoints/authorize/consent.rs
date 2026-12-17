use super::*;
use std::collections::{BTreeMap, BTreeSet};
use tranquil_pds::delegation::ScopePreset;
use tranquil_pds::oauth::permission_set_resolver::ResolveFailure;
use tranquil_scopes::{Coverage, Scope, ScopeSet, Transition};
use tranquil_types::Nsid;

#[derive(Debug, Serialize)]
pub struct ScopeInfo {
    pub scope: String,
    pub legacy: bool,
    pub display: tranquil_scopes::ScopeDisplay,
    pub required: bool,
    pub description: String,
    pub display_name: String,
    pub granted: Option<bool>,
    pub restricted: bool,
    pub superseded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective_scope: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PermissionSetInfo {
    pub nsid: Nsid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub include_scope: String,
    pub expanded: Vec<ScopeInfo>,
    pub granted: Option<bool>,
    pub restricted: bool,
    pub superseded: bool,
}

#[derive(Debug, Serialize)]
pub struct FailedSetInfo {
    // `given_*` is the value as requested by the client.
    // Left as strings because the value from the client could be malformed.
    #[serde(rename = "nsid")]
    pub given_nsid: String,
    #[serde(rename = "aud", skip_serializing_if = "Option::is_none")]
    pub given_aud: Option<String>,
    pub reason: ResolveFailure,
}

#[derive(Debug, Serialize)]
pub struct RejectedScopeInfo {
    // The scope exactly as the client requested it, which may be invalid or malformed.
    pub scope: String,
    pub reason: scope_resolution::ScopeRejection,
}

#[derive(Debug, Serialize)]
pub struct ConsentResponse {
    pub request_uri: String,
    pub client_id: ClientId,
    pub client_name: Option<String>,
    pub client_uri: Option<String>,
    pub logo_uri: Option<String>,
    pub scopes: Vec<ScopeInfo>,
    pub permission_sets: Vec<PermissionSetInfo>,
    pub transition_supersedes: bool,
    pub failed_sets: Vec<FailedSetInfo>,
    pub rejected_scopes: Vec<RejectedScopeInfo>,
    pub show_consent: bool,
    pub did: Did,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_delegation: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_handle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation_level: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ConsentQuery {
    pub request_uri: String,
}

#[derive(Debug, Deserialize)]
pub struct ConsentSubmit {
    pub request_uri: String,
    pub approved_scopes: Vec<String>,
    pub remember: bool,
}

pub async fn consent_get(
    State(state): State<AppState>,
    Query(query): Query<ConsentQuery>,
) -> Response {
    let consent_request_id = RequestId::from(query.request_uri.clone());
    let request_data = match state
        .repos
        .oauth
        .get_authorization_request(&consent_request_id)
        .await
    {
        Ok(Some(data)) => data,
        Ok(None) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid or expired request_uri",
            );
        }
        Err(e) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("Database error: {:?}", e),
            );
        }
    };
    if matches!(
        request_data.auth_stage,
        AuthStage::FirstFactor | AuthStage::Complete
    ) && !crate::browser_binding::is_bound_to_this_browser(&state, &consent_request_id).await
    {
        return other_browser_error();
    }
    let flow_with_user = match AuthFlow::from_request_data(request_data.clone()) {
        Ok(flow) => match flow.require_user() {
            Ok(u) => u,
            Err(_) => {
                return json_error(StatusCode::FORBIDDEN, "access_denied", "Not authenticated");
            }
        },
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "expired_request",
                "Authorization request has expired",
            );
        }
    };

    let did = flow_with_user.did().clone();
    let client_cache = &state.client_metadata_cache;
    let client_metadata = client_cache
        .get(&request_data.parameters.client_id)
        .await
        .ok();
    let requested = scope_resolution::requested_scopes(&request_data.parameters);

    let controller_did: Option<Did> = flow_with_user.controller_did().cloned();
    let delegation_grant =
        match controller_delegation_grant(&state, &did, controller_did.as_ref()).await {
            Ok(grant) => grant,
            Err(response) => return response,
        };

    let authority = match delegation_grant.as_ref() {
        Some(grant) => scope_resolution::Authority::Delegated(&grant.granted_scopes),
        None => scope_resolution::Authority::FullSelf,
    };
    let effective = scope_resolution::resolve(
        &*state.cache,
        &requested,
        &request_data.parameters.rejected_scopes,
        authority,
        client_metadata.as_ref().and_then(|m| m.scope.as_ref()),
    )
    .await;
    let preferences = state
        .repos
        .oauth
        .get_scope_preferences(&did, &request_data.parameters.client_id)
        .await
        .unwrap_or_default();
    let pref_map: BTreeMap<&Scope, bool> =
        preferences.iter().map(|p| (&p.scope, p.granted)).collect();
    let presented: Vec<Scope> = effective.granted.iter().cloned().collect();
    let show_consent = should_show_consent(
        state.repos.oauth.as_ref(),
        &did,
        &request_data.parameters.client_id,
        &presented,
    )
    .await
    .unwrap_or(true);
    let transition_generic = Scope::Transition(Transition::Generic);
    let has_granular_scopes = effective.resolved.scopes().iter().any(is_granular_scope);
    let has_transition_generic = effective.resolved.scopes().contains(&transition_generic);

    let coverage_of = |scope: &Scope| -> Coverage {
        match delegation_grant.as_ref() {
            Some(grant) => grant.granted_scopes.coverage(scope),
            None => Coverage::Full,
        }
    };

    let make_scope_info = |scope: &Scope| -> ScopeInfo {
        let (restricted, effective_scope) = match coverage_of(scope) {
            Coverage::Full => (false, None),
            Coverage::Narrowed(narrowed) => (false, Some(narrowed)),
            Coverage::Withheld => (true, None),
        };
        let described_scope = effective_scope.as_ref().unwrap_or(scope);
        let described = described_scope.to_string();
        let (required, description, display_name, legacy) = if let Some(def) =
            tranquil_pds::oauth::scopes::SCOPE_DEFINITIONS.get(described.as_str())
        {
            let desc = if described == "atproto" && has_granular_scopes {
                "AT Protocol baseline scope (permissions determined by selected options below)"
                    .to_string()
            } else {
                def.description.to_string()
            };
            let name = if described == "atproto" && has_granular_scopes {
                "AT Protocol Access".to_string()
            } else {
                def.display_name.to_string()
            };
            (def.required, desc, name, true)
        } else {
            (
                false,
                format!("Access to {}", described),
                described.to_string(),
                false,
            )
        };
        let granted = pref_map.get(scope).copied();
        let superseded = has_transition_generic
            && *scope != transition_generic
            && transition_generic.covers(scope);
        ScopeInfo {
            scope: scope.to_string(),
            legacy,
            display: described_scope.display(),
            required,
            description,
            display_name,
            granted,
            restricted,
            superseded,
            effective_scope: effective_scope.as_ref().map(ToString::to_string),
        }
    };

    let scopes: Vec<ScopeInfo> = effective
        .granted
        .iter()
        .filter(|scope| !matches!(scope, Scope::Include(_)))
        .map(&make_scope_info)
        .collect();

    let permission_sets: Vec<PermissionSetInfo> = effective
        .bundles
        .iter()
        .map(|bundle| {
            let include = Scope::Include(bundle.include.clone());
            let expanded: Vec<ScopeInfo> = bundle.scopes.iter().map(&make_scope_info).collect();
            let restricted = !expanded.is_empty() && expanded.iter().all(|s| s.restricted);
            let superseded = !expanded.is_empty() && expanded.iter().all(|s| s.superseded);
            PermissionSetInfo {
                nsid: bundle.include.nsid().clone(),
                aud: bundle.include.aud().map(ToString::to_string),
                title: bundle.title.clone(),
                detail: bundle.detail.clone(),
                granted: pref_map.get(&include).copied(),
                include_scope: include.to_string(),
                expanded,
                restricted,
                superseded,
            }
        })
        .collect();

    let failed_sets: Vec<FailedSetInfo> = effective
        .failures
        .iter()
        .map(|f| FailedSetInfo {
            given_nsid: f.include.nsid().to_string(),
            given_aud: f.include.aud().map(ToString::to_string),
            reason: f.reason.clone(),
        })
        .collect();

    let rejected_scopes: Vec<RejectedScopeInfo> = effective
        .rejected
        .iter()
        .map(|r| RejectedScopeInfo {
            scope: r.scope.clone(),
            reason: r.reason,
        })
        .collect();

    let account_handle = state
        .repos
        .user
        .get_handle_by_did(&did)
        .await
        .ok()
        .flatten()
        .map(|h| h.to_string());

    let (is_delegation, controller_did_resp, controller_handle, delegation_level) =
        if let Some(ref ctrl_did) = controller_did {
            let ctrl_handle = state
                .repos
                .user
                .get_handle_by_did(ctrl_did)
                .await
                .ok()
                .flatten()
                .map(|h| h.to_string());

            let level = if let Some(ref grant) = delegation_grant {
                ScopePreset::matching(&grant.granted_scopes)
                    .map(|p| p.label.to_string())
                    .unwrap_or_else(|| "Custom".to_string())
            } else {
                "Unknown".to_string()
            };

            (
                Some(true),
                Some(ctrl_did.to_string()),
                ctrl_handle,
                Some(level),
            )
        } else {
            (None, None, None, None)
        };

    let transition_supersedes =
        scopes.iter().any(|s| s.superseded) || permission_sets.iter().any(|s| s.superseded);

    Json(ConsentResponse {
        request_uri: query.request_uri.clone(),
        client_id: request_data.parameters.client_id.clone(),
        client_name: client_metadata.as_ref().and_then(|m| m.client_name.clone()),
        client_uri: client_metadata.as_ref().and_then(|m| m.client_uri.clone()),
        logo_uri: client_metadata.as_ref().and_then(|m| m.logo_uri.clone()),
        scopes,
        permission_sets,
        transition_supersedes,
        failed_sets,
        rejected_scopes,
        show_consent,
        did: did.clone(),
        handle: account_handle,
        is_delegation,
        controller_did: controller_did_resp,
        controller_handle,
        delegation_level,
    })
    .into_response()
}

pub async fn consent_post(
    State(state): State<AppState>,
    Json(form): Json<ConsentSubmit>,
) -> Response {
    tracing::info!(
        "consent_post: approved_scopes={:?}, remember={}",
        form.approved_scopes,
        form.remember
    );
    let consent_post_request_id = RequestId::from(form.request_uri.clone());
    let request_data = match state
        .repos
        .oauth
        .get_authorization_request(&consent_post_request_id)
        .await
    {
        Ok(Some(data)) => data,
        Ok(None) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid or expired request_uri",
            );
        }
        Err(e) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("Database error: {:?}", e),
            );
        }
    };
    if matches!(
        request_data.auth_stage,
        AuthStage::FirstFactor | AuthStage::Complete
    ) && !crate::browser_binding::is_bound_to_this_browser(&state, &consent_post_request_id)
        .await
    {
        return other_browser_error();
    }
    if request_data.code.is_some() {
        return json_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "This request was already authorized",
        );
    }
    let flow_with_user = match AuthFlow::from_request_data(request_data.clone()) {
        Ok(flow) => match flow.require_user() {
            Ok(u) => u,
            Err(_) => {
                return json_error(StatusCode::FORBIDDEN, "access_denied", "Not authenticated");
            }
        },
        Err(_) => {
            let _ = state
                .repos
                .oauth
                .delete_authorization_request(&consent_post_request_id)
                .await;
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Authorization request has expired",
            );
        }
    };

    let did = flow_with_user.did().clone();
    let requested = scope_resolution::requested_scopes(&request_data.parameters);

    let delegation_grant =
        match controller_delegation_grant(&state, &did, flow_with_user.controller_did()).await {
            Ok(grant) => grant,
            Err(response) => return response,
        };

    let authority = match delegation_grant.as_ref() {
        Some(grant) => scope_resolution::Authority::Delegated(&grant.granted_scopes),
        None => scope_resolution::Authority::FullSelf,
    };
    let client_scope = state
        .client_metadata_cache
        .get(&request_data.parameters.client_id)
        .await
        .ok()
        .and_then(|m| m.scope);
    let effective = scope_resolution::resolve(
        &*state.cache,
        &requested,
        &request_data.parameters.rejected_scopes,
        authority,
        client_scope.as_ref(),
    )
    .await;
    let approved: BTreeSet<Scope> = form
        .approved_scopes
        .iter()
        .filter_map(|scope| scope.parse().ok())
        .collect();
    let approved_failed_sets: Vec<String> = effective
        .failures
        .iter()
        .filter(|f| approved.contains(&Scope::Include(f.include.clone())))
        .map(|f| f.include.nsid().to_string())
        .collect();
    if !approved_failed_sets.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_scope",
            &format!(
                "Could not resolve approved permission set(s): {}",
                approved_failed_sets.join(", ")
            ),
        );
    }
    let Ok(final_approved) = ScopeSet::new(
        approved
            .iter()
            .filter(|scope| effective.granted.contains(scope))
            .cloned(),
    ) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "The atproto scope was requested and must be approved",
        );
    };
    if form.remember {
        let preferences: Vec<ScopePreference> = effective
            .granted
            .iter()
            .map(|scope| ScopePreference {
                scope: scope.clone(),
                granted: approved.contains(scope),
            })
            .collect();
        let _ = state
            .repos
            .oauth
            .upsert_scope_preferences(&did, &request_data.parameters.client_id, &preferences)
            .await;
    }
    if let Err(e) = state
        .repos
        .oauth
        .update_request_scope(&consent_post_request_id, &final_approved)
        .await
    {
        tracing::warn!("Failed to update request scope: {:?}", e);
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Database error",
        );
    }
    let code = match store_authorization_code(
        &state,
        &consent_post_request_id,
        &did,
        flow_with_user.controller_did(),
        request_data.device_id.as_ref(),
    )
    .await
    {
        Ok(code) => code,
        Err(e) => return e.into_response(),
    };
    let redirect_uri = &request_data.parameters.redirect_uri;
    let intermediate_url = build_intermediate_redirect_url(
        redirect_uri,
        code.as_str(),
        request_data.parameters.state.as_deref(),
        request_data.parameters.response_mode.map(|m| m.as_str()),
    );
    tracing::info!(
        intermediate_url = %intermediate_url,
        client_redirect = %redirect_uri,
        "consent_post returning JSON with intermediate URL (for 303 redirect)"
    );
    Json(serde_json::json!({ "redirect_uri": intermediate_url })).into_response()
}

#[derive(Debug, Deserialize)]
pub struct RenewRequest {
    pub request_uri: String,
}

pub async fn authorize_renew(
    State(state): State<AppState>,
    _rate_limit: OAuthRateLimited<OAuthAuthorizeLimit>,
    Json(form): Json<RenewRequest>,
) -> Response {
    let request_id = RequestId::from(form.request_uri.clone());
    let request_data = match state
        .repos
        .oauth
        .get_authorization_request(&request_id)
        .await
    {
        Ok(Some(data)) => data,
        Ok(None) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Unknown authorization request",
            );
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Database error",
            );
        }
    };
    if matches!(
        request_data.auth_stage,
        AuthStage::FirstFactor | AuthStage::Complete
    ) && !crate::browser_binding::is_bound_to_this_browser(&state, &request_id).await
    {
        return other_browser_error();
    }

    if request_data.auth_stage != AuthStage::Complete {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization request not yet authenticated",
        );
    }
    if request_data.code.is_some() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "This request was already authorized",
        );
    }

    let now = Utc::now();
    if request_data.expires_at >= now {
        return Json(serde_json::json!({
            "request_uri": form.request_uri,
            "renewed": false
        }))
        .into_response();
    }

    let staleness = now - request_data.expires_at;
    if staleness.num_seconds() > MAX_RENEWAL_STALENESS_SECONDS {
        let _ = state
            .repos
            .oauth
            .delete_authorization_request(&request_id)
            .await;
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization request expired too long ago to renew",
        );
    }

    let new_expires_at = now + chrono::Duration::seconds(RENEW_EXPIRY_SECONDS);
    match state
        .repos
        .oauth
        .extend_authorization_request_expiry(&request_id, new_expires_at)
        .await
    {
        Ok(true) => Json(serde_json::json!({
            "request_uri": form.request_uri,
            "renewed": true
        }))
        .into_response(),
        Ok(false) => json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization request could not be renewed",
        ),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "Database error",
        ),
    }
}

#[allow(clippy::result_large_err)]
async fn controller_delegation_grant(
    state: &AppState,
    did: &Did,
    controller_did: Option<&Did>,
) -> Result<Option<tranquil_db_traits::DelegationGrant>, Response> {
    let Some(controller_did) = controller_did else {
        return Ok(None);
    };
    match state
        .repos
        .delegation
        .get_delegation(did, controller_did)
        .await
    {
        Ok(Some(grant)) => Ok(Some(grant)),
        Ok(None) => Err(json_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "No delegation grant for this controller",
        )),
        Err(e) => {
            tracing::error!(error = ?e, "Failed to look up delegation grant");
            Err(json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "An error occurred.",
            ))
        }
    }
}
