use crate::common::{base_url, client, get_test_repos};
use crate::helpers::verify_new_account;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn generate_pkce() -> (String, String) {
    let verifier_bytes: [u8; 32] = rand::random();
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let hash = hasher.finalize();
    let code_challenge = URL_SAFE_NO_PAD.encode(hash);
    (code_verifier, code_challenge)
}

async fn setup_mock_client_metadata(redirect_uri: &str) -> MockServer {
    setup_mock_client_metadata_with_scope(redirect_uri, None).await
}

async fn setup_mock_client_metadata_with_scope(
    redirect_uri: &str,
    scope: Option<&str>,
) -> MockServer {
    let mock_server = MockServer::start().await;
    let client_id = mock_server.uri();
    let mut metadata = json!({
        "client_id": client_id,
        "client_name": "Test OAuth Scope Client",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "none",
        "dpop_bound_access_tokens": false
    });
    if let Some(scope) = scope {
        metadata["scope"] = json!(scope);
    }
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
        .mount(&mock_server)
        .await;
    mock_server
}

struct OAuthSession {
    access_token: String,
    #[allow(dead_code)]
    refresh_token: String,
    did: String,
    #[allow(dead_code)]
    client_id: String,
    scope: String,
}

async fn create_user_and_oauth_session_with_scope(
    handle_prefix: &str,
    redirect_uri: &str,
    scope: &str,
) -> (OAuthSession, MockServer) {
    let url = base_url().await;
    let http_client = client();
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..4];
    let handle = format!("{}{}", handle_prefix, suffix);
    let email = format!("{}{}@example.com", handle_prefix, suffix);
    let password = format!("{}Pass123!", handle_prefix);

    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": password
        }))
        .send()
        .await
        .expect("Account creation failed");
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let user_did = account["did"].as_str().unwrap().to_string();

    let _ = verify_new_account(&http_client, &user_did).await;

    let mock_client = setup_mock_client_metadata(redirect_uri).await;
    let client_id = mock_client.uri();
    let (code_verifier, code_challenge) = generate_pkce();

    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", scope),
        ])
        .send()
        .await
        .expect("PAR failed");
    assert!(
        par_res.status() == StatusCode::OK || par_res.status() == StatusCode::CREATED,
        "PAR should succeed, got {}",
        par_res.status()
    );
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap();

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": &password,
            "remember_device": false
        }))
        .send()
        .await
        .expect("Authorize failed");
    assert_eq!(
        auth_res.status(),
        StatusCode::OK,
        "Authorize should return OK"
    );
    let auth_body: Value = auth_res.json().await.unwrap();
    let mut location = auth_body["redirect_uri"]
        .as_str()
        .expect("Expected redirect_uri")
        .to_string();
    if location.contains("/oauth/consent") {
        let consent_res = http_client
            .post(format!("{}/oauth/authorize/consent", url))
            .header("Content-Type", "application/json")
            .json(&json!({"request_uri": request_uri, "approved_scopes": scope.split_whitespace().collect::<Vec<_>>(), "remember": false}))
            .send().await.expect("Consent request failed");
        assert_eq!(
            consent_res.status(),
            StatusCode::OK,
            "Consent should succeed"
        );
        let consent_body: Value = consent_res.json().await.unwrap();
        location = consent_body["redirect_uri"]
            .as_str()
            .expect("Expected redirect_uri from consent")
            .to_string();
    }
    let code = location
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    let token_res = http_client
        .post(format!("{}/oauth/token", url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", &code_verifier),
            ("client_id", &client_id),
        ])
        .send()
        .await
        .expect("Token request failed");
    assert_eq!(token_res.status(), StatusCode::OK);
    let token_body: Value = token_res.json().await.unwrap();

    let session = OAuthSession {
        access_token: token_body["access_token"].as_str().unwrap().to_string(),
        refresh_token: token_body["refresh_token"].as_str().unwrap().to_string(),
        did: user_did,
        client_id,
        scope: scope.to_string(),
    };
    (session, mock_client)
}

#[tokio::test]
async fn test_atproto_scope_denies_repo_writes() {
    let url = base_url().await;
    let http_client = client();
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-full",
        "https://example.com/callback",
        "atproto",
    )
    .await;

    let collection = "app.bsky.feed.post";
    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.repo.createRecord", url))
        .bearer_auth(&session.access_token)
        .json(&json!({
            "repo": session.did,
            "collection": collection,
            "record": {
                "$type": collection,
                "text": "Should be denied",
                "createdAt": Utc::now().to_rfc3339()
            }
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        create_res.status(),
        StatusCode::FORBIDDEN,
        "atproto scope alone should deny creating records"
    );
}

#[tokio::test]
async fn test_atproto_scope_denies_blob_upload() {
    let url = base_url().await;
    let http_client = client();
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-blob",
        "https://example.com/callback",
        "atproto",
    )
    .await;

    let blob_data = b"Test blob data for scope test";
    let upload_res = http_client
        .post(format!("{}/xrpc/com.atproto.repo.uploadBlob", url))
        .bearer_auth(&session.access_token)
        .header("Content-Type", "text/plain")
        .body(blob_data.to_vec())
        .send()
        .await
        .unwrap();

    assert_eq!(
        upload_res.status(),
        StatusCode::FORBIDDEN,
        "atproto scope alone should deny blob upload"
    );
}

#[tokio::test]
async fn test_atproto_scope_denies_batch_writes() {
    let url = base_url().await;
    let http_client = client();
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-batch",
        "https://example.com/callback",
        "atproto",
    )
    .await;

    let collection = "app.bsky.feed.post";
    let now = Utc::now().to_rfc3339();
    let apply_res = http_client
        .post(format!("{}/xrpc/com.atproto.repo.applyWrites", url))
        .bearer_auth(&session.access_token)
        .json(&json!({
            "repo": session.did,
            "writes": [
                {
                    "$type": "com.atproto.repo.applyWrites#create",
                    "collection": collection,
                    "rkey": "batch-scope-1",
                    "value": {
                        "$type": collection,
                        "text": "Batch post 1",
                        "createdAt": now
                    }
                }
            ]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        apply_res.status(),
        StatusCode::FORBIDDEN,
        "atproto scope alone should deny batch writes"
    );
}

#[tokio::test]
async fn test_transition_generic_scope_allows_access() {
    let url = base_url().await;
    let http_client = client();
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-trans",
        "https://example.com/callback",
        "atproto transition:generic",
    )
    .await;

    let collection = "app.bsky.feed.post";
    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.repo.createRecord", url))
        .bearer_auth(&session.access_token)
        .json(&json!({
            "repo": session.did,
            "collection": collection,
            "record": {
                "$type": collection,
                "text": "Post with transition scope",
                "createdAt": Utc::now().to_rfc3339()
            }
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        create_res.status(),
        StatusCode::OK,
        "transition:generic scope combined with atproto should work"
    );
}

#[tokio::test]
async fn test_consent_endpoint_returns_scope_info() {
    let url = base_url().await;
    let http_client = client();

    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let handle = format!("ct{}", suffix);
    let email = format!("ct{}@example.com", suffix);
    let password = "Consent123!";
    let redirect_uri = "https://consent-test.example.com/callback";

    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": password
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let user_did = account["did"].as_str().unwrap();
    let _ = verify_new_account(&http_client, user_did).await;

    let mock_client = setup_mock_client_metadata(redirect_uri).await;
    let client_id = mock_client.uri();
    let (_, code_challenge) = generate_pkce();

    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", "atproto transition:generic"),
        ])
        .send()
        .await
        .unwrap();
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap();

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": password,
            "remember_device": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_res.status(), StatusCode::OK, "Auth should succeed");

    let consent_res = http_client
        .get(format!("{}/oauth/authorize/consent", url))
        .query(&[("request_uri", request_uri)])
        .send()
        .await
        .unwrap();

    assert_eq!(consent_res.status(), StatusCode::OK);
    let consent_body: Value = consent_res.json().await.unwrap();

    assert_eq!(consent_body["client_id"], client_id);
    assert_eq!(consent_body["did"], user_did);
    assert!(consent_body["scopes"].is_array());

    let scopes = consent_body["scopes"].as_array().unwrap();
    assert!(!scopes.is_empty(), "Should have scopes in response");

    let atproto_scope = scopes.iter().find(|s| s["scope"] == "atproto");
    assert!(atproto_scope.is_some(), "Should include atproto scope");
    let atproto = atproto_scope.unwrap();
    assert_eq!(atproto["required"], true, "atproto should be required");
    assert!(atproto["description"].is_string());
    assert!(atproto["display_name"].is_string());

    let transition_scope = scopes.iter().find(|s| s["scope"] == "transition:generic");
    assert!(
        transition_scope.is_some(),
        "Should include transition:generic scope"
    );
    let transition = transition_scope.unwrap();
    assert_eq!(
        transition["required"], false,
        "transition:generic should be optional"
    );
}

#[tokio::test]
async fn test_consent_post_generates_code() {
    let url = base_url().await;
    let http_client = client();

    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let handle = format!("cp{}", suffix);
    let email = format!("cp{}@example.com", suffix);
    let password = "ConsentPost123!";
    let redirect_uri = "https://consent-post.example.com/callback";

    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": password
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let user_did = account["did"].as_str().unwrap();
    let _ = verify_new_account(&http_client, user_did).await;

    let mock_client = setup_mock_client_metadata(redirect_uri).await;
    let client_id = mock_client.uri();
    let (code_verifier, code_challenge) = generate_pkce();

    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", "atproto"),
        ])
        .send()
        .await
        .unwrap();
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap();

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": password,
            "remember_device": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_res.status(), StatusCode::OK, "Auth should succeed");

    let consent_post_res = http_client
        .post(format!("{}/oauth/authorize/consent", url))
        .json(&json!({
            "request_uri": request_uri,
            "approved_scopes": ["atproto"],
            "remember": false
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(consent_post_res.status(), StatusCode::OK);
    let consent_body: Value = consent_post_res.json().await.unwrap();
    assert!(
        consent_body["redirect_uri"].is_string(),
        "Should return redirect URI"
    );

    let redirect_uri_response = consent_body["redirect_uri"].as_str().unwrap();
    assert!(
        redirect_uri_response.contains("code="),
        "Redirect URI should contain authorization code"
    );

    let code = redirect_uri_response
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    let token_res = http_client
        .post(format!("{}/oauth/token", url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", &code_verifier),
            ("client_id", &client_id),
        ])
        .send()
        .await
        .unwrap();

    assert_eq!(
        token_res.status(),
        StatusCode::OK,
        "Token exchange should succeed"
    );
    let token_body: Value = token_res.json().await.unwrap();
    assert!(token_body["access_token"].is_string());
}

#[tokio::test]
async fn test_consent_post_requires_atproto_scope() {
    let url = base_url().await;
    let http_client = client();

    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let handle = format!("cq{}", suffix);
    let email = format!("cq{}@example.com", suffix);
    let password = "ConsentReq123!";
    let redirect_uri = "https://consent-req.example.com/callback";

    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": password
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let user_did = account["did"].as_str().unwrap();
    let _ = verify_new_account(&http_client, user_did).await;

    let mock_client = setup_mock_client_metadata(redirect_uri).await;
    let client_id = mock_client.uri();
    let (_, code_challenge) = generate_pkce();

    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", "atproto transition:generic"),
        ])
        .send()
        .await
        .unwrap();
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap();

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": password,
            "remember_device": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_res.status(), StatusCode::OK, "Auth should succeed");

    let consent_post_res = http_client
        .post(format!("{}/oauth/authorize/consent", url))
        .json(&json!({
            "request_uri": request_uri,
            "approved_scopes": ["transition:generic"],
            "remember": false
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        consent_post_res.status(),
        StatusCode::BAD_REQUEST,
        "Should reject consent without atproto scope"
    );
    let error_body: Value = consent_post_res.json().await.unwrap();
    assert!(
        error_body["error_description"]
            .as_str()
            .unwrap()
            .contains("atproto")
    );
}

#[tokio::test]
async fn test_token_contains_requested_scope() {
    let scope = "atproto transition:generic";
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-token",
        "https://example.com/callback",
        scope,
    )
    .await;

    assert_eq!(
        session.scope, scope,
        "Session should have the requested scope"
    );

    let parts: Vec<&str> = session.access_token.split('.').collect();
    assert_eq!(parts.len(), 3, "Token should be a valid JWT");

    let payload_json = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
    let payload: Value = serde_json::from_slice(&payload_json).unwrap();

    assert!(
        payload["scope"].is_string(),
        "Token payload should contain scope"
    );
    let token_scope = payload["scope"].as_str().unwrap();
    assert!(
        token_scope.contains("atproto"),
        "Token scope should contain atproto"
    );
}

#[tokio::test]
async fn test_dereference_scope_endpoint() {
    let url = base_url().await;
    let http_client = client();
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-deref",
        "https://example.com/callback",
        "atproto",
    )
    .await;

    let deref_res = http_client
        .post(format!("{}/xrpc/com.atproto.temp.dereferenceScope", url))
        .bearer_auth(&session.access_token)
        .json(&json!({
            "scope": "atproto transition:generic"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(deref_res.status(), StatusCode::OK);
    let deref_body: Value = deref_res.json().await.unwrap();
    assert!(deref_body["scope"].is_string());
    let resolved_scope = deref_body["scope"].as_str().unwrap();
    assert!(resolved_scope.contains("atproto"));
    assert!(resolved_scope.contains("transition:generic"));
}

#[tokio::test]
async fn test_dereference_scope_requires_auth() {
    let url = base_url().await;
    let http_client = client();

    let deref_res = http_client
        .post(format!("{}/xrpc/com.atproto.temp.dereferenceScope", url))
        .json(&json!({
            "scope": "atproto"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(
        deref_res.status(),
        StatusCode::UNAUTHORIZED,
        "Should require authentication"
    );
}

#[tokio::test]
async fn test_unrecognized_scope_reaches_consent_and_is_never_granted() {
    let url = base_url().await;
    let http_client = client();
    let redirect_uri = "https://example.com/callback";
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..4];
    let handle = format!("badscope{}", suffix);
    let email = format!("badscope{}@example.com", suffix);
    let password = "BadscopePass123!";

    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({ "handle": handle, "email": email, "password": password }))
        .send()
        .await
        .expect("Account creation failed");
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let user_did = account["did"].as_str().unwrap().to_string();
    let _ = verify_new_account(&http_client, &user_did).await;

    let mock_client = setup_mock_client_metadata(redirect_uri).await;
    let client_id = mock_client.uri();
    let (code_verifier, code_challenge) = generate_pkce();

    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", "atproto chat"),
        ])
        .send()
        .await
        .expect("PAR failed");
    assert!(
        par_res.status() == StatusCode::OK || par_res.status() == StatusCode::CREATED,
        "PAR must not reject an unrecognized scope, got {}",
        par_res.status()
    );
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap().to_string();

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": password,
            "remember_device": false
        }))
        .send()
        .await
        .expect("Authorize failed");
    assert_eq!(auth_res.status(), StatusCode::OK);
    let auth_body: Value = auth_res.json().await.unwrap();
    let location = auth_body["redirect_uri"].as_str().unwrap().to_string();
    assert!(
        location.contains("/oauth/consent"),
        "should land on the consent screen, got {}",
        location
    );

    let consent_get: Value = http_client
        .get(format!(
            "{}/oauth/authorize/consent?request_uri={}",
            url, request_uri
        ))
        .send()
        .await
        .expect("Consent GET failed")
        .json()
        .await
        .unwrap();

    let rejected = consent_get["rejected_scopes"].as_array().unwrap();
    assert_eq!(rejected.len(), 1, "got {:?}", rejected);
    assert_eq!(rejected[0]["scope"].as_str(), Some("chat"));
    assert_eq!(rejected[0]["reason"].as_str(), Some("unrecognized"));
    assert!(
        !consent_get["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["scope"] == "chat"),
        "an unrecognized scope must never be offered as grantable"
    );

    let consent_res = http_client
        .post(format!("{}/oauth/authorize/consent", url))
        .header("Content-Type", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "approved_scopes": ["atproto", "chat"],
            "remember": false
        }))
        .send()
        .await
        .expect("Consent POST failed");
    assert_eq!(consent_res.status(), StatusCode::OK);
    let consent_body: Value = consent_res.json().await.unwrap();
    let location = consent_body["redirect_uri"].as_str().unwrap().to_string();
    let code = location
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();

    let token_res = http_client
        .post(format!("{}/oauth/token", url))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", &code_verifier),
            ("client_id", &client_id),
        ])
        .send()
        .await
        .expect("Token request failed");
    assert_eq!(token_res.status(), StatusCode::OK);
    let token_body: Value = token_res.json().await.unwrap();
    let granted = token_body["scope"].as_str().unwrap();
    assert!(
        granted.split_whitespace().any(|s| s == "atproto"),
        "granted scope was {:?}",
        granted
    );
    assert!(
        !granted.split_whitespace().any(|s| s == "chat"),
        "an unrecognized scope leaked into the issued token: {:?}",
        granted
    );
}

struct PendingAuthorization {
    client_id: String,
    request_uri: String,
    code_verifier: String,
    // Where authorize sent us: the consent screen, or straight to the client with a code.
    location: String,
    _mock: MockServer,
}

const REDIRECT_URI: &str = "https://example.com/callback";

async fn par_and_login(
    handle_prefix: &str,
    requested_scope: &str,
    client_scope: Option<&str>,
    before_login: impl AsyncFnOnce(&str, &str),
) -> PendingAuthorization {
    let url = base_url().await;
    let http_client = client();
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..4];
    let handle = format!("{}{}", handle_prefix, suffix);
    let password = format!("{}Pass123!", handle_prefix);
    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({
            "handle": handle,
            "email": format!("{}{}@example.com", handle_prefix, suffix),
            "password": password
        }))
        .send()
        .await
        .expect("Account creation failed");
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let did = account["did"].as_str().unwrap().to_string();
    let _ = verify_new_account(&http_client, &did).await;

    let mock = setup_mock_client_metadata_with_scope(REDIRECT_URI, client_scope).await;
    let client_id = mock.uri();
    let (code_verifier, code_challenge) = generate_pkce();
    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", requested_scope),
        ])
        .send()
        .await
        .expect("PAR failed");
    assert_eq!(par_res.status(), StatusCode::CREATED, "PAR should succeed");
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap().to_string();

    before_login(&did, &client_id).await;

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": &password,
            "remember_device": false
        }))
        .send()
        .await
        .expect("Authorize failed");
    assert_eq!(auth_res.status(), StatusCode::OK);
    let auth_body: Value = auth_res.json().await.unwrap();
    let location = auth_body["redirect_uri"].as_str().unwrap().to_string();

    PendingAuthorization {
        client_id,
        request_uri,
        code_verifier,
        location,
        _mock: mock,
    }
}

async fn exchange_code(pending: &PendingAuthorization, location: &str) -> Value {
    let code = location
        .split("code=")
        .nth(1)
        .expect("redirect should carry a code")
        .split('&')
        .next()
        .unwrap();
    let token_res = client()
        .post(format!("{}/oauth/token", base_url().await))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", &pending.code_verifier),
            ("client_id", &pending.client_id),
        ])
        .send()
        .await
        .expect("Token request failed");
    assert_eq!(token_res.status(), StatusCode::OK);
    token_res.json().await.unwrap()
}

fn has_scope(scope_str: &str, scope: &str) -> bool {
    scope_str.split_whitespace().any(|s| s == scope)
}

#[tokio::test]
async fn test_par_rejects_scope_without_atproto() {
    let url = base_url().await;
    let mock = setup_mock_client_metadata(REDIRECT_URI).await;
    let client_id = mock.uri();
    let (_, code_challenge) = generate_pkce();
    let par_res = client()
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", "repo:*?action=create"),
        ])
        .send()
        .await
        .expect("PAR failed");
    assert_eq!(par_res.status(), StatusCode::BAD_REQUEST);
    let body: Value = par_res.json().await.unwrap();
    assert_eq!(
        body["error"].as_str(),
        Some("invalid_scope"),
        "got {:?}",
        body
    );
}

#[tokio::test]
async fn test_scope_missing_from_client_metadata_is_not_registered_on_consent() {
    let pending = par_and_login(
        "unreg",
        "atproto identity:*",
        Some("atproto"),
        async |_, _| {},
    )
    .await;
    assert!(pending.location.contains("/oauth/consent"));

    let url = base_url().await;
    let consent_get: Value = client()
        .get(format!(
            "{}/oauth/authorize/consent?request_uri={}",
            url, pending.request_uri
        ))
        .send()
        .await
        .expect("Consent GET failed")
        .json()
        .await
        .unwrap();
    let rejected = consent_get["rejected_scopes"].as_array().unwrap();
    assert_eq!(rejected.len(), 1, "got {:?}", rejected);
    assert_eq!(rejected[0]["scope"].as_str(), Some("identity:*"));
    assert_eq!(rejected[0]["reason"].as_str(), Some("not_registered"));

    let consent_res = client()
        .post(format!("{}/oauth/authorize/consent", url))
        .header("Content-Type", "application/json")
        .json(&json!({
            "request_uri": pending.request_uri,
            "approved_scopes": ["atproto", "identity:*"],
            "remember": false
        }))
        .send()
        .await
        .expect("Consent POST failed");
    assert_eq!(consent_res.status(), StatusCode::OK);
    let consent_body: Value = consent_res.json().await.unwrap();
    let token = exchange_code(&pending, consent_body["redirect_uri"].as_str().unwrap()).await;
    let granted = token["scope"].as_str().unwrap();
    assert!(!has_scope(granted, "identity:*"), "granted {:?}", granted);
}

/// A remembered consent skips the consent screen, so the scope stored on the token must be
/// filtered at issuance rather than copied from the raw request. Otherwise a scope the client
/// has since dropped from its metadata survives in storage and comes back on refresh.
#[tokio::test]
async fn test_remembered_scope_later_unregistered_never_reaches_a_token() {
    let pending = par_and_login(
        "remember",
        "atproto identity:*",
        Some("atproto"),
        async |did, client_id| {
            let prefs =
                ["atproto", "identity:*"].map(|scope| tranquil_pds::oauth::db::ScopePreference {
                    scope: scope.parse().unwrap(),
                    granted: true,
                });
            get_test_repos()
                .await
                .oauth
                .upsert_scope_preferences(
                    &did.parse().unwrap(),
                    &tranquil_types::ClientId::new(client_id.to_string()),
                    &prefs,
                )
                .await
                .expect("seeding scope preferences failed");
        },
    )
    .await;
    assert!(
        !pending.location.contains("/oauth/consent"),
        "remembered consent should skip the consent screen, got {}",
        pending.location
    );

    let token = exchange_code(&pending, &pending.location).await;
    assert!(!has_scope(token["scope"].as_str().unwrap(), "identity:*"));

    let token_id = {
        let payload = token["access_token"]
            .as_str()
            .unwrap()
            .split('.')
            .nth(1)
            .unwrap();
        let claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        tranquil_types::TokenId::new(claims["sid"].as_str().expect("sid claim"))
    };
    let row = get_test_repos()
        .await
        .oauth
        .get_token_by_id(&token_id)
        .await
        .expect("get_token_by_id query failed")
        .expect("token row should exist");
    let row_scope = row.scope.expect("token row should have a scope");
    assert!(
        !has_scope(&row_scope.to_string(), "identity:*"),
        "stored {:?}",
        row_scope
    );

    let refresh_res = client()
        .post(format!("{}/oauth/token", base_url().await))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", token["refresh_token"].as_str().unwrap()),
            ("client_id", &pending.client_id),
        ])
        .send()
        .await
        .expect("Refresh request failed");
    assert_eq!(refresh_res.status(), StatusCode::OK);
    let refreshed: Value = refresh_res.json().await.unwrap();
    assert!(
        !has_scope(refreshed["scope"].as_str().unwrap(), "identity:*"),
        "refresh granted {:?}",
        refreshed["scope"]
    );
}

const PROXY_LXM: &str = "io.atcr.getManifest";
const PROXY_SERVICE_ID: &str = "test_service";

async fn setup_mock_proxy_service() -> (MockServer, String) {
    let server = MockServer::start().await;
    let uri = server.uri();
    let host = uri
        .strip_prefix("http://")
        .expect("mock uri should be http");
    let did = format!("did:web:{host}");

    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": did,
            "service": [{
                "id": format!("#{PROXY_SERVICE_ID}"),
                "type": "TestService",
                "serviceEndpoint": uri,
            }]
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(format!("/xrpc/{PROXY_LXM}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "manifest": [] })))
        .mount(&server)
        .await;

    (server, did)
}

async fn proxied_call(access_token: &str, service_did: &str) -> reqwest::Response {
    client()
        .get(format!("{}/xrpc/{}", base_url().await, PROXY_LXM))
        .bearer_auth(access_token)
        .header("atproto-proxy", format!("{service_did}#{PROXY_SERVICE_ID}"))
        .send()
        .await
        .expect("Proxied request failed")
}

#[tokio::test]
async fn test_rpc_scope_with_service_fragment_allows_proxied_call() {
    let (_service, service_did) = setup_mock_proxy_service().await;
    let scope = format!("atproto rpc:{PROXY_LXM}?aud={service_did}#{PROXY_SERVICE_ID}");
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "rpcfrag",
        "https://example.com/rpc-fragment-callback",
        &scope,
    )
    .await;

    let res = proxied_call(&session.access_token, &service_did).await;
    let status = res.status();
    assert_eq!(
        status,
        StatusCode::OK,
        "a scope audienced to did#serviceId must cover a call proxied to that service, got {} {:?}",
        status,
        res.text().await
    );
}

#[tokio::test]
async fn test_rpc_scope_with_bare_did_is_refused_for_proxied_call() {
    let (_service, service_did) = setup_mock_proxy_service().await;
    let scope = format!("atproto rpc:{PROXY_LXM}?aud={service_did}");
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "rpcbare",
        "https://example.com/rpc-bare-callback",
        &scope,
    )
    .await;

    let res = proxied_call(&session.access_token, &service_did).await;
    let status = res.status();
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a bare DID audience must not cover a call proxied to a service on that DID, got {} {:?}",
        status,
        res.text().await
    );
}

#[tokio::test]
async fn test_list_sessions_returns_the_scopes_an_oauth_session_was_granted() {
    let url = base_url().await;
    let http_client = client();
    let (session, _mock) = create_user_and_oauth_session_with_scope(
        "scope-list",
        "https://example.com/callback",
        "atproto account:session?action=manage",
    )
    .await;

    let res = http_client
        .get(format!("{}/xrpc/_account.listSessions", url))
        .bearer_auth(&session.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    let oauth_session = body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["sessionType"] == json!("oauth"))
        .expect("the OAuth session should be listed");

    assert_eq!(
        oauth_session["scopes"],
        json!(["atproto", "account:session?action=manage"])
    );
}

#[tokio::test]
async fn test_consent_is_bound_to_the_browser_that_signed_in() {
    let url = base_url().await;
    let http_client = client();

    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let handle = format!("cb{}", suffix);
    let email = format!("cb{}@example.com", suffix);
    let password = "ConsentBound123!";
    let redirect_uri = "https://consent-bound.example.com/callback";

    let create_res = http_client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", url))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": password
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::OK);
    let account: Value = create_res.json().await.unwrap();
    let _ = verify_new_account(&http_client, account["did"].as_str().unwrap()).await;

    let mock_client = setup_mock_client_metadata(redirect_uri).await;
    let client_id = mock_client.uri();
    let (_, code_challenge) = generate_pkce();

    let par_res = http_client
        .post(format!("{}/oauth/par", url))
        .form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", redirect_uri),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
            ("scope", "atproto"),
        ])
        .send()
        .await
        .unwrap();
    let par_body: Value = par_res.json().await.unwrap();
    let request_uri = par_body["request_uri"].as_str().unwrap();

    let auth_res = http_client
        .post(format!("{}/oauth/authorize", url))
        .header("Accept", "application/json")
        .json(&json!({
            "request_uri": request_uri,
            "username": &handle,
            "password": password,
            "remember_device": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_res.status(), StatusCode::OK, "Auth should succeed");

    let consent = |browser: reqwest::Client| async move {
        browser
            .post(format!("{}/oauth/authorize/consent", url))
            .json(&json!({
                "request_uri": request_uri,
                "approved_scopes": ["atproto"],
                "remember": false
            }))
            .send()
            .await
            .unwrap()
    };

    let no_cookie = consent(reqwest::Client::new()).await;
    assert_eq!(
        no_cookie.status(),
        StatusCode::FORBIDDEN,
        "Knowing the request_uri shouldn't be enough to approve someone else's sign-in"
    );
    assert!(
        no_cookie
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|cookie| cookie.starts_with("oauth_browser=")),
        "A browser without a cookie should be handed one"
    );
    let other_browser = consent(crate::common::other_browser_client()).await;
    assert_eq!(other_browser.status(), StatusCode::FORBIDDEN);

    let consent_get = crate::common::other_browser_client()
        .get(format!("{}/oauth/authorize/consent", url))
        .query(&[("request_uri", request_uri)])
        .send()
        .await
        .unwrap();
    assert_eq!(consent_get.status(), StatusCode::FORBIDDEN);

    let same_browser = consent(http_client.clone()).await;
    assert_eq!(same_browser.status(), StatusCode::OK);
    let body: Value = same_browser.json().await.unwrap();
    assert!(body["redirect_uri"].as_str().unwrap().contains("code="));

    let replay = consent(http_client.clone()).await;
    assert_eq!(
        replay.status(),
        StatusCode::FORBIDDEN,
        "A request that already has a code shouldn't hand out another"
    );
}
