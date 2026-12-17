use super::*;

pub async fn authorize_get(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
    uri: axum::http::Uri,
) -> Response {
    let user_agent = extract_user_agent(&headers);
    let cookie_test = extract_cookie_test(&headers);
    let has_passed_cookie_test = matches!(cookie_test, Some(CookieTest::Succeeded));
    let has_existing_device_session = extract_device_cookie(&headers).is_some();
    let mut success_cookie_val: Option<String> = None;

    macro_rules! respond {
        ($e:expr) => {{
            let mut __resp: Response = ($e).into_response();
            if let Some(ref cookie) = success_cookie_val {
                if let Ok(val) = axum::http::HeaderValue::from_str(cookie) {
                    __resp.headers_mut().append(SET_COOKIE, val);
                }
            }
            __resp
        }};
    }

    if user_agent
        .as_ref()
        .is_some_and(|ua| ua.contains("iPhone OS"))
        && !has_passed_cookie_test
        && !has_existing_device_session
    {
        let current = uri.to_string();
        tracing::info!(
            ua = ?user_agent,
            has_passed_cookie_test,
            has_existing_device_session,
            redirect_test = ?query.redirect_test,
            "entering iOS cookie-preservation test"
        );

        match query.redirect_test.as_deref() {
            None => {
                tracing::info!("iOS user-agent detected, beginning cookie-preservation test");
                let cookie = make_cookie_test(CookieTest::Testing);
                let html = build_form_redirect_html(uri.query(), &[("redirect-test", "1")]);
                return (
                    StatusCode::OK,
                    [
                        (SET_COOKIE, cookie),
                        (CACHE_CONTROL, "no-store".to_string()),
                        (CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                    ],
                    html,
                )
                    .into_response();
            }
            Some("1") => {
                if cookie_test.is_some() {
                    tracing::info!("cookie-test passed, browser preserves cookies on redirect");
                    success_cookie_val = Some(make_cookie_test(CookieTest::Succeeded));
                } else {
                    tracing::info!("cookie-test failed on first attempt, showing retry");
                    let cookie = make_cookie_test(CookieTest::Testing);
                    let continue_url = current.replace("redirect-test=1", "redirect-test=2");
                    let html = cookie_retry_html(&continue_url);
                    return (
                        StatusCode::OK,
                        [
                            (SET_COOKIE, cookie),
                            (CACHE_CONTROL, "no-store".to_string()),
                            (CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                        ],
                        html,
                    )
                        .into_response();
                }
            }
            Some(_) => {
                if cookie_test.is_some() {
                    tracing::info!("cookie-test passed on retry");
                    success_cookie_val = Some(make_cookie_test(CookieTest::Succeeded));
                } else {
                    tracing::info!("cookie-test failed after retry, redirecting with OAuth error");
                    if let Some(ref request_uri) = query.request_uri {
                        let err_request_id = RequestId::from(request_uri.clone());
                        if let Ok(Some(data)) = state
                            .repos
                            .oauth
                            .get_authorization_request(&err_request_id)
                            .await
                        {
                            let _ = state
                                .repos
                                .oauth
                                .delete_authorization_request(&err_request_id)
                                .await;
                            let sep = if data.parameters.redirect_uri.contains('?') {
                                '&'
                            } else {
                                '?'
                            };
                            let mut redirect_url = format!(
                                "{}error=ERR_COOKIES_UNSUPPORTED&error_description={}",
                                data.parameters.redirect_uri,
                                url_encode(
                                    "Cookies are required for authorization. Please enable cookies in your browser settings and try again."
                                )
                            );
                            redirect_url.insert(data.parameters.redirect_uri.len(), sep);
                            if let Some(ref s) = data.parameters.state {
                                redirect_url.push_str(&format!("&state={}", url_encode(s)));
                            }
                            return redirect_see_other(&redirect_url);
                        }
                    }
                    return redirect_to_frontend_error(
                        "ERR_COOKIES_UNSUPPORTED",
                        "Cookies are required for authorization. Please enable cookies in your browser settings and try again.",
                    );
                }
            }
        }
    }

    let request_uri = match query.request_uri {
        Some(uri) => uri,
        None => {
            if wants_json(&headers) {
                return respond!((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "Missing request_uri parameter. Use PAR to initiate authorization."
                    })),
                ));
            }
            return respond!(redirect_to_frontend_error(
                "invalid_request",
                "Missing request_uri parameter. Use PAR to initiate authorization.",
            ));
        }
    };
    let request_id = RequestId::from(request_uri.clone());
    let request_data = match state
        .repos
        .oauth
        .get_authorization_request(&request_id)
        .await
    {
        Ok(Some(data)) => data,
        Ok(None) => {
            if wants_json(&headers) {
                return respond!((
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "Invalid or expired request_uri. Please start a new authorization request."
                    })),
                ));
            }
            return respond!(redirect_to_frontend_error(
                "invalid_request",
                "Invalid or expired request_uri. Please start a new authorization request.",
            ));
        }
        Err(e) => {
            if wants_json(&headers) {
                return respond!((
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "server_error",
                        "error_description": format!("Database error: {:?}", e)
                    })),
                ));
            }
            return respond!(redirect_to_frontend_error(
                "server_error",
                "A database error occurred."
            ));
        }
    };
    if request_data.expires_at < Utc::now() {
        let _ = state
            .repos
            .oauth
            .delete_authorization_request(&request_id)
            .await;
        if wants_json(&headers) {
            return respond!((
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_request",
                    "error_description": "Authorization request has expired. Please start a new request."
                })),
            ));
        }
        return respond!(redirect_to_frontend_error(
            "invalid_request",
            "Authorization request has expired. Please start a new request.",
        ));
    }
    let client_cache = &state.client_metadata_cache;
    let client_name = client_cache
        .get(&request_data.parameters.client_id)
        .await
        .ok()
        .and_then(|m| m.client_name);
    if wants_json(&headers) {
        return respond!(Json(AuthorizeResponse {
            client_id: request_data.parameters.client_id.clone(),
            client_name: client_name.clone(),
            scope: request_data
                .parameters
                .scope
                .as_ref()
                .map(ToString::to_string),
            redirect_uri: request_data.parameters.redirect_uri.clone(),
            state: request_data.parameters.state.clone(),
            login_hint: request_data.parameters.login_hint.clone(),
            auto_prompt_passkey: tranquil_config::get().frontend.auto_prompt_passkey,
        }));
    }
    let force_new_account = query.new_account.unwrap_or(false);

    if let Some(ref login_hint) = request_data.parameters.login_hint {
        tracing::info!(login_hint = %login_hint, "Checking login_hint for delegation");
        let hostname_for_handles = tranquil_config::get().server.hostname_without_port();
        let normalized = NormalizedLoginIdentifier::normalize(login_hint, hostname_for_handles);
        tracing::info!(normalized = %normalized, "Normalized login_hint");

        let hint_identifier = tranquil_types::AtIdentifier::new(normalized.as_str()).ok();
        let hint_lookup = match hint_identifier {
            Some(ref id) => state.repos.user.get_login_check_by_identifier(id).await,
            None => Ok(None),
        };
        match hint_lookup {
            Ok(Some(user)) => {
                tracing::info!(did = %user.did, has_password = user.password_hash.is_some(), "Found user for login_hint");
                let is_delegated = state
                    .repos
                    .delegation
                    .is_delegated_account(&user.did)
                    .await
                    .unwrap_or(false);
                let has_password = user.password_hash.is_some();
                tracing::info!(is_delegated = %is_delegated, has_password = %has_password, "Delegation check");

                if is_delegated {
                    tracing::info!("Redirecting to delegation auth");
                    if let Err(e) = state
                        .repos
                        .oauth
                        .set_authorization_did(&request_id, &user.did, None, AuthStage::None)
                        .await
                    {
                        tracing::error!(error = %e, "Failed to set delegated DID on authorization request");
                        return respond!(redirect_to_frontend_error(
                            "server_error",
                            "Failed to initialize delegation flow",
                        ));
                    }
                    return respond!(redirect_see_other(&format!(
                        "/app/oauth/delegation?request_uri={}&delegated_did={}",
                        url_encode(&request_uri),
                        url_encode(&user.did)
                    )));
                }
            }
            Ok(None) => {
                tracing::info!(normalized = %normalized, "No user found for login_hint");
            }
            Err(e) => {
                tracing::error!(error = %e, "Error looking up user for login_hint");
            }
        }
    } else {
        tracing::info!("No login_hint in request");
    }

    if request_data.parameters.prompt == Some(Prompt::Create) {
        return respond!(redirect_see_other(&format!(
            "/app/oauth/register?request_uri={}",
            url_encode(&request_uri)
        )));
    }

    if !force_new_account
        && let Some(device_id) = extract_device_cookie(&headers)
        && let Ok(accounts) = state
            .repos
            .oauth
            .get_device_accounts(&device_id.clone())
            .await
        && !accounts.is_empty()
    {
        let login_hint_param = request_data
            .parameters
            .login_hint
            .as_ref()
            .map(|h| format!("&login_hint={}", url_encode(h)))
            .unwrap_or_default();
        return respond!(redirect_see_other(&format!(
            "/app/oauth/accounts?request_uri={}{}",
            url_encode(&request_uri),
            login_hint_param
        )));
    }
    respond!(redirect_see_other(&format!(
        "/app/oauth/login?request_uri={}",
        url_encode(&request_uri)
    )))
}

pub async fn authorize_get_json(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Result<Json<AuthorizeResponse>, OAuthError> {
    let request_uri = query
        .request_uri
        .ok_or_else(|| OAuthError::InvalidRequest("request_uri is required".to_string()))?;
    let request_id_json = RequestId::from(request_uri.clone());
    let request_data = state
        .repos
        .oauth
        .get_authorization_request(&request_id_json)
        .await
        .map_err(tranquil_pds::oauth::db_err_to_oauth)?
        .ok_or_else(|| OAuthError::InvalidRequest("Invalid or expired request_uri".to_string()))?;
    if request_data.expires_at < Utc::now() {
        let _ = state
            .repos
            .oauth
            .delete_authorization_request(&request_id_json)
            .await;
        return Err(OAuthError::InvalidRequest(
            "request_uri has expired".to_string(),
        ));
    }
    Ok(Json(AuthorizeResponse {
        client_id: request_data.parameters.client_id.clone(),
        client_name: None,
        scope: request_data
            .parameters
            .scope
            .as_ref()
            .map(ToString::to_string),
        redirect_uri: request_data.parameters.redirect_uri.clone(),
        state: request_data.parameters.state.clone(),
        login_hint: request_data.parameters.login_hint.clone(),
        auto_prompt_passkey: tranquil_config::get().frontend.auto_prompt_passkey,
    }))
}

#[derive(Debug, Serialize)]
pub struct AccountInfo {
    pub did: String,
    pub handle: Handle,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AccountsResponse {
    pub accounts: Vec<AccountInfo>,
    pub request_uri: String,
}

fn mask_email(email: &str) -> String {
    if let Some(at_pos) = email.find('@') {
        let local = &email[..at_pos];
        let domain = &email[at_pos..];
        if local.len() <= 2 {
            format!("{}***{}", local.chars().next().unwrap_or('*'), domain)
        } else {
            let first = local.chars().next().unwrap_or('*');
            let last = local.chars().last().unwrap_or('*');
            format!("{}***{}{}", first, last, domain)
        }
    } else {
        "***".to_string()
    }
}

pub async fn authorize_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let request_uri = match query.request_uri {
        Some(uri) => uri,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_request",
                    "error_description": "Missing request_uri parameter"
                })),
            )
                .into_response();
        }
    };
    let device_id = match extract_device_cookie(&headers) {
        Some(id) => id,
        None => {
            return Json(AccountsResponse {
                accounts: vec![],
                request_uri,
            })
            .into_response();
        }
    };
    let accounts = match state.repos.oauth.get_device_accounts(&device_id).await {
        Ok(accts) => accts,
        Err(_) => {
            return Json(AccountsResponse {
                accounts: vec![],
                request_uri,
            })
            .into_response();
        }
    };
    let account_infos: Vec<AccountInfo> = accounts
        .into_iter()
        .map(|row| AccountInfo {
            did: row.did.to_string(),
            handle: row.handle,
            email: row.email.map(|e| mask_email(&e)),
        })
        .collect();
    Json(AccountsResponse {
        accounts: account_infos,
        request_uri,
    })
    .into_response()
}

pub async fn authorize_post(
    State(state): State<AppState>,
    _rate_limit: OAuthRateLimited<OAuthAuthorizeLimit>,
    headers: HeaderMap,
    client_ip: ClientIp,
    Json(form): Json<AuthorizeSubmit>,
) -> Response {
    let json_response = wants_json(&headers);
    let form_request_id = RequestId::from(form.request_uri.clone());
    let request_data = match state
        .repos
        .oauth
        .get_authorization_request(&form_request_id)
        .await
    {
        Ok(Some(data)) => data,
        Ok(None) => {
            if json_response {
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "error": "invalid_request",
                        "error_description": "Invalid or expired request_uri."
                    })),
                )
                    .into_response();
            }
            return redirect_to_frontend_error(
                "invalid_request",
                "Invalid or expired request_uri. Please start a new authorization request.",
            );
        }
        Err(e) => {
            if json_response {
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({
                        "error": "server_error",
                        "error_description": format!("Database error: {:?}", e)
                    })),
                )
                    .into_response();
            }
            return redirect_to_frontend_error("server_error", &format!("Database error: {:?}", e));
        }
    };
    if request_data.expires_at < Utc::now() {
        let _ = state
            .repos
            .oauth
            .delete_authorization_request(&form_request_id)
            .await;
        if json_response {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": "invalid_request",
                    "error_description": "Authorization request has expired."
                })),
            )
                .into_response();
        }
        return redirect_to_frontend_error(
            "invalid_request",
            "Authorization request has expired. Please start a new request.",
        );
    }
    let show_login_error = |error_msg: &str, json: bool| -> Response {
        if json {
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "access_denied",
                    "error_description": error_msg
                })),
            )
                .into_response();
        }
        redirect_see_other(&format!(
            "/app/oauth/login?request_uri={}&error={}",
            url_encode(&form.request_uri),
            url_encode(error_msg)
        ))
    };
    let hostname_for_handles = tranquil_config::get().server.hostname_without_port();
    let normalized_username =
        NormalizedLoginIdentifier::normalize(&form.username, hostname_for_handles);
    tracing::debug!(
        original_username = %form.username,
        normalized_username = %normalized_username,
        pds_hostname = %tranquil_config::get().server.hostname,
        "Normalized username for lookup"
    );
    let login_identifier = tranquil_types::AtIdentifier::new(normalized_username.as_str()).ok();
    let login_lookup = match login_identifier {
        Some(ref id) => state.repos.user.get_login_info_by_identifier(id).await,
        None => Ok(None),
    };
    let user = match login_lookup {
        Ok(Some(u)) => u,
        Ok(None) => {
            let _ = bcrypt::verify(
                &form.password,
                "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4.VTtYw1ZzQKZqmK",
            );
            return show_login_error("Invalid identifier or password.", json_response);
        }
        Err(_) => return show_login_error("An error occurred. Please try again.", json_response),
    };
    if user.deactivated_at.is_some() {
        return show_login_error("This account has been deactivated.", json_response);
    }
    if user.takedown_ref.is_some() {
        return show_login_error("This account has been taken down.", json_response);
    }
    if user.account_type.is_delegated() {
        if state
            .repos
            .oauth
            .set_authorization_did(&form_request_id, &user.did, None, AuthStage::None)
            .await
            .is_err()
        {
            return show_login_error("An error occurred. Please try again.", json_response);
        }
        let redirect_url = format!(
            "/app/oauth/delegation?request_uri={}&delegated_did={}",
            url_encode(&form.request_uri),
            url_encode(&user.did)
        );
        if json_response {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "next": "delegation",
                    "delegated_did": user.did,
                    "redirect": redirect_url
                })),
            )
                .into_response();
        }
        return redirect_see_other(&redirect_url);
    }

    if !user.password_required {
        if state
            .repos
            .oauth
            .set_authorization_did(&form_request_id, &user.did, None, AuthStage::None)
            .await
            .is_err()
        {
            return show_login_error("An error occurred. Please try again.", json_response);
        }
        let redirect_url = format!(
            "/app/oauth/passkey?request_uri={}",
            url_encode(&form.request_uri)
        );
        if json_response {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "next": "passkey",
                    "redirect": redirect_url
                })),
            )
                .into_response();
        }
        return redirect_see_other(&redirect_url);
    }

    let password_valid = match &user.password_hash {
        Some(hash) => tranquil_pds::auth::verify_password(&form.password, hash),
        None => false,
    };
    if !password_valid {
        return show_login_error("Invalid identifier or password.", json_response);
    }
    if tranquil_accounts::verification::verification_blocks_login(&user.channel_verification) {
        let resend_info =
            tranquil_accounts::verification::auto_resend_verification(&state, &user.did).await;
        let handle = resend_info
            .as_ref()
            .map(|r| r.handle.to_string())
            .unwrap_or_else(|| form.username.clone());
        let channel = resend_info
            .map(|r| r.channel.as_str().to_owned())
            .unwrap_or_else(|| user.preferred_comms_channel.as_str().to_owned());
        if json_response {
            return (
                axum::http::StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "account_not_verified",
                    "error_description": "Please verify your account before logging in.",
                    "did": user.did,
                    "handle": handle,
                    "channel": channel
                })),
            )
                .into_response();
        }
        return redirect_see_other(&format!(
            "/app/oauth/login?request_uri={}&error={}",
            url_encode(&form.request_uri),
            url_encode("account_not_verified")
        ));
    }
    let device_cookie = extract_device_cookie(&headers);
    let requirement = match begin_second_factor(
        &state,
        &user.did,
        &form_request_id,
        device_cookie.as_ref(),
    )
    .await
    {
        Ok(req) => req,
        Err(e) => {
            tracing::error!(did = %user.did, error = %e, "begin_second_factor failed in authorize_post");
            return show_login_error("An error occurred. Please try again.", json_response);
        }
    };
    crate::browser_binding::bind_request_to_browser(&state, &form_request_id).await;
    if !matches!(requirement, SecondFactorRequirement::None)
        && state
            .repos
            .oauth
            .set_authorization_did(&form_request_id, &user.did, None, AuthStage::FirstFactor)
            .await
            .is_err()
    {
        return show_login_error("An error occurred. Please try again.", json_response);
    }
    match requirement {
        SecondFactorRequirement::None => {}
        SecondFactorRequirement::Totp => {
            if json_response {
                return Json(serde_json::json!({ "needs_totp": true })).into_response();
            }
            return redirect_see_other(&format!(
                "/app/oauth/totp?request_uri={}",
                url_encode(&form.request_uri)
            ));
        }
        SecondFactorRequirement::Code { channel, notice } => {
            if notice.dispatch(&state, &user.did).await.is_err() {
                return show_login_error(UNDELIVERABLE_CODE, json_response);
            }
            if json_response {
                return Json(serde_json::json!({
                    "needs_2fa": true,
                    "channel": channel
                }))
                .into_response();
            }
            return redirect_see_other(&format!(
                "/app/oauth/2fa?request_uri={}&channel={}",
                url_encode(&form.request_uri),
                url_encode(channel)
            ));
        }
    }
    let mut device_id: Option<DeviceId> = device_cookie;
    let mut new_cookie: Option<String> = None;
    if form.remember_device {
        let final_device_id = if let Some(existing_id) = &device_id {
            existing_id.clone()
        } else {
            let new_id = DeviceId::generate();
            let device_data = DeviceData {
                session_id: SessionId::generate(),
                user_agent: extract_user_agent(&headers),
                ip_address: client_ip.into_string(),
                last_seen_at: Utc::now(),
            };
            if state
                .repos
                .oauth
                .create_device(&new_id, &device_data)
                .await
                .is_ok()
            {
                new_cookie = Some(make_device_cookie(&new_id));
                device_id = Some(new_id.clone());
            }
            new_id
        };
        let _ = state
            .repos
            .oauth
            .upsert_account_device(&user.did, &final_device_id)
            .await;
    }
    let set_auth_device_id = device_id.clone();
    if state
        .repos
        .oauth
        .set_authorization_did(
            &form_request_id,
            &user.did,
            set_auth_device_id.as_ref(),
            AuthStage::Complete,
        )
        .await
        .is_err()
    {
        return show_login_error("An error occurred. Please try again.", json_response);
    }
    let requested_scopes: Vec<tranquil_scopes::Scope> =
        scope_resolution::requested_scopes(&request_data.parameters)
            .iter()
            .cloned()
            .collect();
    let needs_consent = should_show_consent(
        state.repos.oauth.as_ref(),
        &user.did,
        &request_data.parameters.client_id,
        &requested_scopes,
    )
    .await
    .unwrap_or(true);
    if needs_consent {
        let consent_url = format!(
            "/app/oauth/consent?request_uri={}",
            url_encode(&form.request_uri)
        );
        if json_response {
            if let Some(cookie) = new_cookie {
                return (
                    StatusCode::OK,
                    [(SET_COOKIE, cookie)],
                    Json(serde_json::json!({"redirect_uri": consent_url})),
                )
                    .into_response();
            }
            return Json(serde_json::json!({"redirect_uri": consent_url})).into_response();
        }
        if let Some(cookie) = new_cookie {
            return (
                StatusCode::SEE_OTHER,
                [(SET_COOKIE, cookie), (LOCATION, consent_url)],
            )
                .into_response();
        }
        return redirect_see_other(&consent_url);
    }
    let code = match store_authorization_code(
        &state,
        &form_request_id,
        &user.did,
        None,
        device_id.as_ref(),
    )
    .await
    {
        Ok(code) => code,
        Err(e) => return show_login_error(e.description(), json_response),
    };
    if json_response {
        let redirect_url = build_intermediate_redirect_url(
            &request_data.parameters.redirect_uri,
            code.as_str(),
            request_data.parameters.state.as_deref(),
            request_data.parameters.response_mode.map(|m| m.as_str()),
        );
        if let Some(cookie) = new_cookie {
            (
                StatusCode::OK,
                [(SET_COOKIE, cookie)],
                Json(serde_json::json!({"redirect_uri": redirect_url})),
            )
                .into_response()
        } else {
            Json(serde_json::json!({"redirect_uri": redirect_url})).into_response()
        }
    } else {
        let redirect_url = build_success_redirect(
            &request_data.parameters.redirect_uri,
            code.as_str(),
            request_data.parameters.state.as_deref(),
            request_data.parameters.response_mode.map(|m| m.as_str()),
        );
        if let Some(cookie) = new_cookie {
            (
                StatusCode::SEE_OTHER,
                [(SET_COOKIE, cookie), (LOCATION, redirect_url)],
            )
                .into_response()
        } else {
            redirect_see_other(&redirect_url)
        }
    }
}

pub async fn authorize_select(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(form): Json<AuthorizeSelectSubmit>,
) -> Response {
    let json_error = |status: StatusCode, error: &str, description: &str| -> Response {
        (
            status,
            Json(serde_json::json!({
                "error": error,
                "error_description": description
            })),
        )
            .into_response()
    };
    let select_request_id = RequestId::from(form.request_uri.clone());
    let request_data = match state
        .repos
        .oauth
        .get_authorization_request(&select_request_id)
        .await
    {
        Ok(Some(data)) => data,
        Ok(None) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid or expired request_uri. Please start a new authorization request.",
            );
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "An error occurred. Please try again.",
            );
        }
    };
    if request_data.expires_at < Utc::now() {
        let _ = state
            .repos
            .oauth
            .delete_authorization_request(&select_request_id)
            .await;
        return json_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Authorization request has expired. Please start a new request.",
        );
    }
    let device_id = match extract_device_cookie(&headers) {
        Some(id) => id,
        None => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "No device session found. Please sign in.",
            );
        }
    };
    let did: Did = match form.did.parse() {
        Ok(d) => d,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "Invalid DID format.",
            );
        }
    };
    let verify_device_id = device_id.clone();
    let account_valid = match state
        .repos
        .oauth
        .verify_account_on_device(&verify_device_id, &did)
        .await
    {
        Ok(valid) => valid,
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "An error occurred. Please try again.",
            );
        }
    };
    if !account_valid {
        return json_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "This account is not available on this device. Please sign in.",
        );
    }
    let user = match state.repos.user.get_2fa_status_by_did(&did).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return json_error(
                StatusCode::FORBIDDEN,
                "access_denied",
                "Account not found. Please sign in.",
            );
        }
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "An error occurred. Please try again.",
            );
        }
    };
    if tranquil_accounts::verification::verification_blocks_login(&user.channel_verification) {
        let resend_info =
            tranquil_accounts::verification::auto_resend_verification(&state, &did).await;
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "account_not_verified",
                "error_description": "Please verify your account before logging in.",
                "did": did,
                "handle": resend_info.as_ref().map(|r| r.handle.to_string()),
                "channel": resend_info.as_ref().map(|r| r.channel.as_str())
            })),
        )
            .into_response();
    }
    let requirement = match begin_second_factor(&state, &did, &select_request_id, Some(&device_id))
        .await
    {
        Ok(req) => req,
        Err(e) => {
            tracing::error!(did = %did, error = %e, "begin_second_factor failed in authorize_select");
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "An error occurred. Please try again.",
            );
        }
    };
    crate::browser_binding::bind_request_to_browser(&state, &select_request_id).await;
    if !matches!(requirement, SecondFactorRequirement::None)
        && state
            .repos
            .oauth
            .set_authorization_did(
                &select_request_id,
                &did,
                Some(&device_id),
                AuthStage::FirstFactor,
            )
            .await
            .is_err()
    {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "An error occurred. Please try again.",
        );
    }
    match requirement {
        SecondFactorRequirement::None => {}
        SecondFactorRequirement::Totp => {
            return Json(serde_json::json!({ "needs_totp": true })).into_response();
        }
        SecondFactorRequirement::Code { channel, notice } => {
            if notice.dispatch(&state, &did).await.is_err() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    UNDELIVERABLE_CODE,
                );
            }
            return Json(serde_json::json!({
                "needs_2fa": true,
                "channel": channel
            }))
            .into_response();
        }
    }
    let _ = state
        .repos
        .oauth
        .upsert_account_device(&did, &device_id)
        .await;

    if state
        .repos
        .oauth
        .set_authorization_did(
            &select_request_id,
            &did,
            Some(&device_id),
            AuthStage::Complete,
        )
        .await
        .is_err()
    {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "An error occurred. Please try again.",
        );
    }
    let consent_url = format!(
        "/app/oauth/consent?request_uri={}",
        url_encode(&form.request_uri)
    );
    Json(serde_json::json!({"redirect_uri": consent_url})).into_response()
}
