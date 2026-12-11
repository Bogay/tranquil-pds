use crate::common::*;
use k256::ecdsa::SigningKey;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tranquil_types::{Did, DidKey, signing_key_to_did_key};

#[tokio::test]
async fn test_plc_operation_auth() {
    let client = client();
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.requestPlcOperationSignature",
            base_url().await
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.signPlcOperation",
            base_url().await
        ))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.submitPlcOperation",
            base_url().await
        ))
        .json(&json!({ "operation": {} }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let (token, _) = create_account_and_login(&client).await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.requestPlcOperationSignature",
            base_url().await
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_sign_plc_operation_validation() {
    let client = client();
    let (token, _) = create_account_and_login(&client).await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.signPlcOperation",
            base_url().await
        ))
        .bearer_auth(&token)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.signPlcOperation",
            base_url().await
        ))
        .bearer_auth(&token)
        .json(&json!({ "token": "invalid-token-12345" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body: serde_json::Value = res.json().await.unwrap();
    assert!(body["error"] == "InvalidToken" || body["error"] == "ExpiredToken");
}

#[tokio::test]
async fn test_submit_plc_operation_validation() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let did = Did::new(did).expect("valid did");
    let hostname =
        std::env::var("PDS_HOSTNAME").unwrap_or_else(|_| format!("127.0.0.1:{}", app_port()));
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.submitPlcOperation",
            base_url().await
        ))
        .bearer_auth(&token)
        .json(&json!({ "operation": { "type": "invalid_type" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.submitPlcOperation",
            base_url().await
        ))
        .bearer_auth(&token)
        .json(&json!({
            "operation": { "type": "plc_operation", "rotationKeys": [], "verificationMethods": {},
                "alsoKnownAs": [], "services": {}, "prev": null }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let handle = did.as_str().split(':').next_back().unwrap_or("user");
    let res = client.post(format!("{}/xrpc/com.atproto.identity.submitPlcOperation", base_url().await))
        .bearer_auth(&token).json(&json!({
            "operation": { "type": "plc_operation", "rotationKeys": ["did:key:z123"],
                "verificationMethods": { "atproto": "did:key:z456" },
                "alsoKnownAs": [format!("at://{}", handle)],
                "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": "https://wrong.example.com" } },
                "prev": null, "sig": "fake_signature" }
        })).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = client.post(format!("{}/xrpc/com.atproto.identity.submitPlcOperation", base_url().await))
        .bearer_auth(&token).json(&json!({
            "operation": { "type": "plc_operation", "rotationKeys": ["did:key:zWrongRotationKey123"],
                "verificationMethods": { "atproto": "did:key:zWrongVerificationKey456" },
                "alsoKnownAs": [format!("at://{}", handle)],
                "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": format!("https://{}", hostname) } },
                "prev": null, "sig": "fake_signature" }
        })).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["error"], "InvalidRequest");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or("")
            .contains("signing key")
            || body["message"].as_str().unwrap_or("").contains("rotation")
    );
    let res = client.post(format!("{}/xrpc/com.atproto.identity.submitPlcOperation", base_url().await))
        .bearer_auth(&token).json(&json!({
            "operation": { "type": "plc_operation", "rotationKeys": ["did:key:z123"],
                "verificationMethods": { "atproto": "did:key:z456" },
                "alsoKnownAs": ["at://totally.wrong.handle"],
                "services": { "atproto_pds": { "type": "AtprotoPersonalDataServer", "endpoint": format!("https://{}", hostname) } },
                "prev": null, "sig": "fake_signature" }
        })).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = client.post(format!("{}/xrpc/com.atproto.identity.submitPlcOperation", base_url().await))
        .bearer_auth(&token).json(&json!({
            "operation": { "type": "plc_operation", "rotationKeys": ["did:key:z123"],
                "verificationMethods": { "atproto": "did:key:z456" },
                "alsoKnownAs": ["at://user"],
                "services": { "atproto_pds": { "type": "WrongServiceType", "endpoint": format!("https://{}", hostname) } },
                "prev": null, "sig": "fake_signature" }
        })).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    expect_bad_request(
        &client,
        &token,
        "com.atproto.identity.submitPlcOperation",
        json!({ "operation": plc_operation_without_kem(&did).await }),
        "would remove",
    )
    .await;
    let mut foreign_kem = plc_operation_without_kem(&did).await;
    foreign_kem["verificationMethods"]["atproto_kem"] = json!(tranquil_types::kem_to_did_key(
        p256::SecretKey::random(&mut rand::thread_rng()).public_key()
    ));
    expect_bad_request(
        &client,
        &token,
        "com.atproto.identity.submitPlcOperation",
        json!({ "operation": foreign_kem }),
        "Incorrect KEM key",
    )
    .await;
}

#[tokio::test]
async fn test_plc_token_lifecycle() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.requestPlcOperationSignature",
            base_url().await
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let repos = get_test_repos().await;
    let parsed_did = Did::new(did.clone()).unwrap();
    let tokens = repos
        .infra
        .get_plc_tokens_by_did(&parsed_did)
        .await
        .unwrap();
    assert!(
        !tokens.is_empty(),
        "PLC token should be created in database"
    );
    let first = &tokens[0];
    // The token is persisted in canonical (normalized) form: uppercase base32,
    // 10 chars, no hyphen. The hyphenated display form only appears in the email.
    assert_eq!(
        first.token.len(),
        10,
        "Stored token should be the 10-char canonical form"
    );
    assert!(
        !first.token.contains('-'),
        "Stored token should not contain a hyphen"
    );
    assert_eq!(
        first.token,
        first.token.to_uppercase(),
        "Stored token should be uppercase"
    );
    assert!(
        first.expires_at > chrono::Utc::now(),
        "Token should not be expired"
    );
    let diff = first.expires_at - chrono::Utc::now();
    assert!(
        diff.num_minutes() >= 9 && diff.num_minutes() <= 11,
        "Token should expire in ~10 minutes"
    );
    let token1 = first.token.clone();
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.requestPlcOperationSignature",
            base_url().await
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let tokens2 = repos
        .infra
        .get_plc_tokens_by_did(&parsed_did)
        .await
        .unwrap();
    let token2 = &tokens2[0].token;
    assert_ne!(
        token1, *token2,
        "Second request should generate a new token"
    );
    let count = repos
        .infra
        .count_plc_tokens_by_did(&parsed_did)
        .await
        .unwrap();
    assert_eq!(count, 1, "Should only have one token per user");
}

async fn post_xrpc(
    client: &reqwest::Client,
    token: &str,
    method: &str,
    body: Value,
) -> (StatusCode, Value) {
    let res = client
        .post(format!("{}/xrpc/{method}", base_url().await))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap();
    (res.status(), res.json().await.expect("response body"))
}

async fn expect_bad_request(
    client: &reqwest::Client,
    token: &str,
    method: &str,
    body: Value,
    message_fragment: &str,
) -> Value {
    let (status, body) = post_xrpc(client, token, method, body).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "{method} must reject the request, got {body}"
    );
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains(message_fragment),
        "error message should contain {message_fragment:?}: {body}"
    );
    body
}

async fn post_plc_event(client: &reqwest::Client, did: &str, event: Value) {
    client
        .post(format!(
            "{}/{}",
            MOCK_PLC.get().expect("mock plc directory").uri(),
            did
        ))
        .json(&event)
        .send()
        .await
        .unwrap();
}

fn plc_operation_authorizing(rotation_keys: &[DidKey], did: &str) -> Value {
    json!({
        "type": "plc_operation",
        "rotationKeys": rotation_keys,
        "alsoKnownAs": [format!("at://{}", did)],
        "verificationMethods": {}, "services": {}, "prev": null, "sig": "somesignature"
    })
}

async fn lock_account_key_out_of_rotation_keys(client: &reqwest::Client, did: &str) {
    let foreign = signing_key_to_did_key(&k256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap());
    post_plc_event(
        client,
        did,
        plc_operation_authorizing(std::slice::from_ref(&foreign), did),
    )
    .await;
}

async fn minted_plc_token(client: &reqwest::Client, token: &str, did: &Did) -> String {
    let (status, _) = post_xrpc(
        client,
        token,
        "com.atproto.identity.requestPlcOperationSignature",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    get_test_repos()
        .await
        .infra
        .get_plc_tokens_by_did(did)
        .await
        .unwrap()[0]
        .token
        .clone()
}

async fn rejected_sign(lock_key: bool, extra_body: Value, message_fragment: &str) {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    if lock_key {
        lock_account_key_out_of_rotation_keys(&client, &did).await;
    }
    let mut body = extra_body;
    body["token"] = json!(minted_plc_token(&client, &token, &Did::new(did).unwrap()).await);
    expect_bad_request(
        &client,
        &token,
        "com.atproto.identity.signPlcOperation",
        body,
        message_fragment,
    )
    .await;
}

#[tokio::test]
async fn test_plc_req_fails_without_verified_channel() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let repos = get_test_repos().await;
    let parsed_did = Did::new(did.clone()).unwrap();
    repos
        .user
        .set_email_verified(user_id_of(repos, &parsed_did).await, false)
        .await
        .unwrap();
    expect_bad_request(
        &client,
        &token,
        "com.atproto.identity.requestPlcOperationSignature",
        json!({}),
        "notification channels",
    )
    .await;
}

#[tokio::test]
async fn test_sign_reject_unauthed_empty_or_malformed_rotation_keys() {
    rejected_sign(true, json!({}), "isn't an authorized rotation key").await;
    rejected_sign(false, json!({ "rotationKeys": [] }), "can't be empty").await;
    rejected_sign(
        false,
        json!({ "rotationKeys": ["did:plc:notakey"] }),
        "Invalid rotation key",
    )
    .await;
}

#[tokio::test]
async fn test_sign_plc_operation_allows_replacing_rotation_keys() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let legacy_did_key =
        signing_key_to_did_key(&SigningKey::from_slice(&LEGACY_ROTATION_KEY).unwrap());
    post_plc_event(
        &client,
        &did,
        plc_operation_authorizing(std::slice::from_ref(&legacy_did_key), &did),
    )
    .await;
    let plc_token = minted_plc_token(&client, &token, &Did::new(did.clone()).unwrap()).await;
    let foreign_did_key = signing_key_to_did_key(&SigningKey::from_slice(&[0x42; 32]).unwrap());
    let (status, body) = post_xrpc(
        &client,
        &token,
        "com.atproto.identity.signPlcOperation",
        json!({ "token": plc_token, "rotationKeys": [foreign_did_key] }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "signing must accept a rotationset that drops our beloved ones: {body}"
    );
    assert_eq!(
        body["operation"]["rotationKeys"],
        json!([foreign_did_key]),
        "submitted set must be admitted unmodified: {body}"
    );
    assert!(
        tranquil_pds::plc::verify_operation_signature(
            &body["operation"],
            std::slice::from_ref(&legacy_did_key)
        )
        .unwrap_or(false),
        "signed op must verify against legacy rotation key: {body}"
    );
}

#[tokio::test]
async fn test_update_handle_should_fail_signing_key_isnt_rotation_key() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    lock_account_key_out_of_rotation_keys(&client, &did).await;
    let parsed_did = Did::new(did).unwrap();
    let repos = get_test_repos().await;
    let current_handle = || async {
        repos
            .user
            .get_id_and_handle_by_did(&parsed_did)
            .await
            .unwrap()
            .expect("account row")
            .handle
    };
    let handle_before = current_handle().await;
    expect_bad_request(
        &client,
        &token,
        "com.atproto.identity.updateHandle",
        json!({ "handle": format!("locked{}", &uuid::Uuid::new_v4().simple().to_string()[..10]) }),
        "isn't an authorized rotation key",
    )
    .await;
    assert_eq!(
        current_handle().await,
        handle_before,
        "PLC operation that didn't take effect shouldn't touch account's handle"
    );
}

#[tokio::test]
async fn test_submit_reject_malformed_rotation_keys() {
    let client = client();
    let (token, _) = create_account_and_login(&client).await;
    for (rotation_keys, message_fragment) in [
        (json!([42]), "must be strings"),
        (json!("did:key:zNotAnArray"), "must be an array"),
    ] {
        expect_bad_request(
            &client,
            &token,
            "com.atproto.identity.submitPlcOperation",
            json!({ "operation": { "type": "plc_operation", "rotationKeys": rotation_keys,
                "verificationMethods": {}, "alsoKnownAs": [], "services": {}, "prev": null,
                "sig": "fake" } }),
            message_fragment,
        )
        .await;
    }
}

async fn plc_operation_without_kem(did: &Did) -> Value {
    let repos = get_test_repos().await;
    let key_bytes = crate::helpers::get_user_signing_key(did.as_str())
        .await
        .expect("user signing key");
    let signing_key = SigningKey::from_slice(&key_bytes).expect("signing key");
    let handle = repos
        .user
        .get_handle_by_did(did)
        .await
        .ok()
        .flatten()
        .expect("user handle");
    let hostname =
        std::env::var("PDS_HOSTNAME").unwrap_or_else(|_| format!("127.0.0.1:{}", app_port()));
    let did_key = signing_key_to_did_key(&signing_key);
    json!({
        "type": "plc_operation",
        "rotationKeys": [did_key.clone()],
        "verificationMethods": {
            "atproto": did_key
        },
        "alsoKnownAs": [format!("at://{}", handle)],
        "services": {
            "atproto_pds": {
                "type": "AtprotoPersonalDataServer",
                "endpoint": format!("https://{}", hostname)
            }
        },
        "prev": null,
        "sig": "test_signature_base64"
    })
}

async fn deactivate_account(client: &reqwest::Client, token: &str) {
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.deactivateAccount",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await
        .expect("deactivate failed");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn last_op_of(client: &reqwest::Client, did: &Did) -> Value {
    let mock_plc = MOCK_PLC.get().expect("mock plc directory");
    client
        .get(format!("{}/{}/log/last", mock_plc.uri(), did))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn activate_account(client: &reqwest::Client, token: &str) -> reqwest::Response {
    client
        .post(format!(
            "{}/xrpc/com.atproto.server.activateAccount",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({}))
        .send()
        .await
        .expect("activate failed")
}

async fn published_kem_of(client: &reqwest::Client, did: &Did) -> Value {
    last_op_of(client, did).await["verificationMethods"]["atproto_kem"].clone()
}

#[tokio::test]
async fn test_add_missing_kem_key_publishes_and_stores_a_key() {
    if is_store_backend() {
        return;
    }
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let did = Did::new(did).unwrap();
    let user_id = user_id_of(get_test_repos().await, &did).await;
    sqlx::query("DELETE FROM user_kem_keys WHERE user_id = $1")
        .bind(user_id)
        .execute(get_test_db_pool().await)
        .await
        .expect("delete the kem key");

    tranquil_startup::add_missing_kem_key(get_test_app_state().await, user_id, &did)
        .await
        .expect("add missing kem key");

    let credentials: Value = client
        .get(format!(
            "{}/xrpc/com.atproto.identity.getRecommendedDidCredentials",
            base_url().await
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(credentials["verificationMethods"]["atproto_kem"].is_string());
    assert_eq!(
        last_op_of(&client, &did).await["verificationMethods"],
        credentials["verificationMethods"]
    );
}

// I was thinking that we should in fact mess with existing KEM keys
// to ensure that there's only tranquil's one in case there's a missing
// or different one, but that's not very user friendly and diverges with
// how we handle signing keys.
#[tokio::test]
async fn activate_account_doesnt_mess_with_published_kem_key() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let did = Did::new(did).expect("valid did");
    deactivate_account(&client, &token).await;
    let mut last_op = last_op_of(&client, &did).await;
    let foreign_kem = json!(tranquil_types::kem_to_did_key(
        p256::SecretKey::random(&mut rand::thread_rng()).public_key()
    ));
    last_op["verificationMethods"]["atproto_kem"] = foreign_kem.clone();
    post_plc_event(&client, did.as_str(), last_op).await;
    let activate = activate_account(&client, &token).await;
    assert_eq!(activate.status(), StatusCode::OK);
    assert_eq!(
        published_kem_of(&client, &did).await,
        foreign_kem,
        "activation mustn't rewrite KEM key in the DID doc"
    );

    let (token, did) = create_account_and_login(&client).await;
    let did = Did::new(did).expect("valid did");
    deactivate_account(&client, &token).await;
    let mut last_op = last_op_of(&client, &did).await;
    last_op["verificationMethods"]
        .as_object_mut()
        .expect("verification methods")
        .remove("atproto_kem");
    post_plc_event(&client, did.as_str(), last_op).await;
    let activate = activate_account(&client, &token).await;
    assert_eq!(activate.status(), StatusCode::OK);
    assert!(
        published_kem_of(&client, &did).await.is_null(),
        "activation mustn't re-add a KEM key when it's missing"
    );
}

#[tokio::test]
async fn test_update_handle_should_mention_tombstoned_did() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    post_plc_event(
        &client,
        &did,
        json!({ "type": "plc_tombstone", "prev": "bafyreig6xxxxxyyyyyzzzzzz", "sig": "test" }),
    )
    .await;
    expect_bad_request(
        &client,
        &token,
        "com.atproto.identity.updateHandle",
        json!({ "handle": format!("tomb{}", &uuid::Uuid::new_v4().simple().to_string()[..10]) }),
        "tombstoned",
    )
    .await;
}

#[tokio::test]
async fn sign_plc_op_n_update_handle_with_legacy_rotation_key() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let legacy_did_key =
        signing_key_to_did_key(&SigningKey::from_slice(&LEGACY_ROTATION_KEY).unwrap());
    post_plc_event(
        &client,
        &did,
        plc_operation_authorizing(std::slice::from_ref(&legacy_did_key), &did),
    )
    .await;
    let plc_token = minted_plc_token(&client, &token, &Did::new(did.clone()).unwrap()).await;
    let (status, body) = post_xrpc(
        &client,
        &token,
        "com.atproto.identity.signPlcOperation",
        json!({ "token": plc_token }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "signPlcOperation must become happy when only the legacy rotation key is authorized: {body}"
    );
    assert!(
        tranquil_pds::plc::verify_operation_signature(
            &body["operation"],
            std::slice::from_ref(&legacy_did_key)
        )
        .unwrap_or(false),
        "signed op must verify against legacy rotation key: {body}"
    );
    let new_handle = format!(
        "legacy{}.pds.test",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    );
    let (status, body) = post_xrpc(
        &client,
        &token,
        "com.atproto.identity.updateHandle",
        json!({ "handle": new_handle.clone() }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "updateHandle must be accepted even when only legacy rotation key is authorized: {body}"
    );
    let stored_handle = get_test_repos()
        .await
        .user
        .get_id_and_handle_by_did(&Did::new(did.clone()).unwrap())
        .await
        .unwrap()
        .expect("account row")
        .handle;
    assert_eq!(
        stored_handle, new_handle,
        "successful PLC handle update must update account's handle"
    );
    let last_op: Value = client
        .get(format!(
            "{}/{}/log/last",
            MOCK_PLC.get().expect("mock plc directory").uri(),
            did
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        last_op["alsoKnownAs"][0],
        json!(format!("at://{}", new_handle)),
        "plcdir op must move alsoKnownAs to new handle: {last_op}"
    );
    assert!(
        tranquil_pds::plc::verify_operation_signature(
            &last_op,
            std::slice::from_ref(&legacy_did_key)
        )
        .unwrap_or(false),
        "handle-change op must verify w the legacy rotation key: {last_op}"
    );
}
