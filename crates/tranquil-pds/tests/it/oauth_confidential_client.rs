use crate::common::{base_url, client, get_test_repos, pds_hostname};
use crate::helpers::setup_new_user;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{Duration, Utc};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tranquil_oauth::{
    AuthorizationRequestParameters, CodeChallengeMethod, RefreshToken, ResponseType, TokenData,
    TokenId, VerifiedClientAuth, compute_es256_jkt, es256_signing_key_to_jwk,
};
use tranquil_types::{ClientId, Did};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const KEY_ID: &str = "test-key";
const REDIRECT_URI: &str = "https://example.com/callback";

async fn setup_confidential_client_metadata(signing_key: &SigningKey) -> MockServer {
    let mock_server = MockServer::start().await;
    let mut public_key =
        serde_json::to_value(es256_signing_key_to_jwk(signing_key).unwrap()).unwrap();
    public_key["kid"] = json!(KEY_ID);
    let metadata = json!({
        "client_id": mock_server.uri(),
        "client_name": "Test Confidential Client",
        "redirect_uris": [REDIRECT_URI],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": { "keys": [public_key] },
        "dpop_bound_access_tokens": false
    });
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(metadata))
        .mount(&mock_server)
        .await;
    mock_server
}

fn client_assertion(signing_key: &SigningKey, client_id: &ClientId) -> String {
    let now = Utc::now().timestamp();
    let header = json!({ "alg": "ES256", "kid": KEY_ID });
    let payload = json!({
        "iss": client_id.as_str(),
        "sub": client_id.as_str(),
        "aud": format!("https://{}", pds_hostname()),
        "jti": uuid::Uuid::new_v4().to_string(),
        "iat": now,
        "exp": now + 60,
    });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let signature: Signature = signing_key.sign(signing_input.as_bytes());
    format!(
        "{}.{}",
        signing_input,
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}

fn public_session(did: &Did, client_id: &ClientId, refresh_token: &RefreshToken) -> TokenData {
    let now = Utc::now();
    TokenData {
        did: did.clone(),
        token_id: TokenId::generate(),
        created_at: now,
        updated_at: now,
        expires_at: now + Duration::days(14),
        client_id: client_id.clone(),
        client_auth: Some(VerifiedClientAuth::None),
        device_id: None,
        parameters: AuthorizationRequestParameters {
            response_type: ResponseType::Code,
            client_id: client_id.clone(),
            redirect_uri: REDIRECT_URI.to_string(),
            scope: None,
            state: None,
            code_challenge: "x".to_string(),
            code_challenge_method: CodeChallengeMethod::S256,
            response_mode: None,
            login_hint: None,
            dpop_jkt: None,
            prompt: None,
            extra: None,
            rejected_scopes: Vec::new(),
        },
        details: None,
        code: None,
        current_refresh_token: Some(refresh_token.clone()),
        scope: None,
        controller_did: None,
    }
}

#[tokio::test]
async fn public_session_upgrades_to_confidential_on_refresh() {
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let mock_client = setup_confidential_client_metadata(&signing_key).await;
    let client_id = ClientId::from(mock_client.uri());
    let (did, _) = setup_new_user("confidential").await;
    let did = Did::new(did).unwrap();
    let refresh_token = RefreshToken::generate();
    let repos = get_test_repos().await;
    repos
        .oauth
        .create_token(&public_session(&did, &client_id, &refresh_token))
        .await
        .unwrap();

    let res = client()
        .post(format!("{}/oauth/token", base_url().await))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", client_id.as_str()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            (
                "client_assertion",
                &client_assertion(&signing_key, &client_id),
            ),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let body: Value = res.json().await.unwrap();
    let new_refresh_token = RefreshToken::from(body["refresh_token"].as_str().unwrap().to_string());
    let (_, session) = repos
        .oauth
        .get_token_by_refresh_token(&new_refresh_token)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        session.client_auth,
        Some(VerifiedClientAuth::PrivateKeyJwt {
            kid: Some(KEY_ID.to_string()),
            alg: "ES256".to_string(),
            jkt: compute_es256_jkt(&signing_key).unwrap(),
        })
    );
    assert!(session.expires_at > Utc::now() + Duration::days(59));
}
