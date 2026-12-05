use crate::common::*;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use k256::ecdsa::{SigningKey, signature::Signer};
use reqwest::StatusCode;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn test_create_self_hosted_did_web() {
    let client = client();
    let handle = format!("sw{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url().await
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    if res.status() != StatusCode::OK {
        let body: Value = res.json().await.unwrap_or(json!({"error": "parse failed"}));
        panic!("createAccount failed: {:?}", body);
    }
    let body: Value = res.json().await.expect("Response was not JSON");
    let did = body["did"].as_str().expect("No DID in response");
    assert!(
        did.starts_with("did:web:"),
        "DID should start with did:web:, got: {}",
        did
    );
    assert!(
        did.contains(&handle),
        "DID should contain handle {}, got: {}",
        handle,
        did
    );
    assert!(
        !did.contains(":u:"),
        "Self-hosted did:web should use subdomain format (no :u:), got: {}",
        did
    );
    let jwt = verify_new_account(&client, did).await;
    let res = client
        .get(format!("{}/u/{}/did.json", base_url().await, handle))
        .send()
        .await
        .expect("Failed to fetch DID doc via path");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "Self-hosted did:web should have DID doc served by PDS (via path for backwards compat)"
    );
    let doc: Value = res.json().await.expect("DID doc was not JSON");
    assert_eq!(doc["id"], did);
    assert!(
        doc["verificationMethod"][0]["publicKeyMultibase"].is_string(),
        "DID doc should have publicKeyMultibase"
    );
    assert_eq!(
        doc["verificationMethod"][1]["id"],
        format!("{}#atproto_kem", did)
    );
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(&jwt)
        .json(&json!({
            "repo": did,
            "collection": "app.bsky.feed.post",
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "Hello from did:web!",
                "createdAt": chrono::Utc::now().to_rfc3339()
            }
        }))
        .send()
        .await
        .expect("Failed to create post");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "Self-hosted did:web account should be able to create records"
    );
}

#[tokio::test]
async fn test_external_did_web_no_local_doc() {
    let client = client();
    let base = base_url().await;
    let mock_server = MockServer::start().await;
    let mock_uri = mock_server.uri();
    let mock_addr = mock_uri.trim_start_matches("http://");
    let did = format!("did:web:{}", mock_addr.replace(":", "%3A"));
    let handle = format!("xw{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let pds_endpoint = crate::common::pds_endpoint();

    let reserve_res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.reserveSigningKey",
            base
        ))
        .json(&json!({ "did": did }))
        .send()
        .await
        .expect("Failed to reserve signing key");
    assert_eq!(reserve_res.status(), StatusCode::OK);
    let reserve_body: Value = reserve_res.json().await.expect("Response was not JSON");
    let signing_key = reserve_body["signingKey"]
        .as_str()
        .expect("No signingKey returned");
    let public_key_multibase = signing_key
        .strip_prefix("did:key:")
        .expect("signingKey should start with did:key:");

    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{}#atproto", did),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": public_key_multibase
        }],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds_endpoint
        }]
    });
    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(did_doc))
        .mount(&mock_server)
        .await;
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web-external",
        "did": did,
        "signingKey": signing_key
    });
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    if res.status() != StatusCode::OK {
        let body: Value = res.json().await.unwrap_or(json!({"error": "parse failed"}));
        panic!("createAccount failed: {:?}", body);
    }
    let res = client
        .get(format!("{}/u/{}/did.json", base, handle))
        .send()
        .await
        .expect("Failed to fetch DID doc");
    assert_eq!(
        res.status(),
        StatusCode::NOT_FOUND,
        "External did:web should NOT have DID doc served by PDS"
    );
    let body: Value = res.json().await.expect("Response was not JSON");
    assert!(
        body["message"].as_str().unwrap_or("").contains("External"),
        "Error message should indicate external did:web"
    );
}

async fn reserve_signing_key(client: &reqwest::Client, base: &str, did: &str) -> String {
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.reserveSigningKey",
            base
        ))
        .json(&json!({ "did": did }))
        .send()
        .await
        .expect("Failed to reserve signing key");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response wasn't JSON");
    body["signingKey"]
        .as_str()
        .expect("No signingKey returned")
        .to_string()
}

async fn assert_reserved_key_placement_rejected(
    build_methods: impl FnOnce(&str, &str, &str) -> Value,
) {
    let client = client();
    let base = base_url().await;
    let mock_server = MockServer::start().await;
    let mock_uri = mock_server.uri();
    let mock_addr = mock_uri.trim_start_matches("http://");
    let did = format!("did:web:{}", mock_addr.replace(":", "%3A"));
    let handle = format!("wm{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let pds_endpoint = crate::common::pds_endpoint();

    let signing_key = reserve_signing_key(&client, base, &did).await;
    let signing_multibase = signing_key
        .strip_prefix("did:key:")
        .expect("signingKey should start with did:key:");

    let decoy_did = format!(
        "did:web:{}.nel.pet",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    );
    let decoy_key = reserve_signing_key(&client, base, &decoy_did).await;
    let decoy_multibase = decoy_key
        .strip_prefix("did:key:")
        .expect("decoy signingKey should start with did:key:");

    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": build_methods(signing_multibase, decoy_multibase, &did),
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds_endpoint
        }]
    });
    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(did_doc))
        .mount(&mock_server)
        .await;

    let payload = json!({
        "handle": handle,
        "email": format!("{}@nel.pet", handle),
        "password": "Testpass123!",
        "didType": "web-external",
        "did": did,
        "signingKey": signing_key
    });
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_ne!(
        res.status(),
        StatusCode::OK,
        "createAccount must reject a did:web doc whose #atproto method isn't the reserved signing key"
    );
    let body: Value = res.json().await.expect("Response was not JSON");
    let message = body["message"]
        .as_str()
        .or_else(|| body["error"].as_str())
        .unwrap_or("");
    assert!(
        message.contains("reserved signing key"),
        "error should report signing-key mismatch, got: {:?}",
        body
    );
}

#[tokio::test]
async fn test_external_did_web_signing_key_under_wrong_method_rejected() {
    assert_reserved_key_placement_rejected(|signing_multibase, decoy_multibase, did| {
        json!([
            {
                "id": format!("{}#atproto", did),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": decoy_multibase
            },
            {
                "id": format!("{}#atproto_reserved", did),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signing_multibase
            }
        ])
    })
    .await;
}

#[tokio::test]
async fn test_external_did_web_signing_key_under_foreign_atproto_fragment_rejected() {
    assert_reserved_key_placement_rejected(|signing_multibase, decoy_multibase, did| {
        json!([
            {
                "id": "did:web:squid.nel.pet#atproto",
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signing_multibase
            },
            {
                "id": format!("{}#atproto", did),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": decoy_multibase
            }
        ])
    })
    .await;
}

#[tokio::test]
async fn test_plc_operations_blocked_for_did_web() {
    let client = client();
    let handle = format!("pb{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url().await
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    let did = body["did"].as_str().expect("No DID").to_string();
    let jwt = verify_new_account(&client, &did).await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.signPlcOperation",
            base_url().await
        ))
        .bearer_auth(&jwt)
        .json(&json!({
            "token": "fake-token"
        }))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "signPlcOperation should be blocked for did:web users"
    );
    let body: Value = res.json().await.expect("Response was not JSON");
    assert!(
        body["message"].as_str().unwrap_or("").contains("did:plc"),
        "Error should mention did:plc: {:?}",
        body
    );
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.identity.submitPlcOperation",
            base_url().await
        ))
        .bearer_auth(&jwt)
        .json(&json!({
            "operation": {}
        }))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "submitPlcOperation should be blocked for did:web users"
    );
}

#[tokio::test]
async fn test_get_recommended_did_credentials_no_rotation_keys_for_did_web() {
    let client = client();
    let handle = format!("cr{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url().await
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    let did = body["did"].as_str().expect("No DID").to_string();
    let jwt = verify_new_account(&client, &did).await;
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.identity.getRecommendedDidCredentials",
            base_url().await
        ))
        .bearer_auth(&jwt)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    let rotation_keys = body["rotationKeys"]
        .as_array()
        .expect("rotationKeys should be an array");
    assert!(
        rotation_keys.is_empty(),
        "did:web should have no rotation keys, got: {:?}",
        rotation_keys
    );
    assert!(
        body["verificationMethods"].is_object(),
        "verificationMethods should be present"
    );
    assert!(body["services"].is_object(), "services should be present");
}

#[tokio::test]
async fn test_did_plc_still_works_with_did_type_param() {
    let client = client();
    let handle = format!("pt{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "plc"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url().await
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    let did = body["did"].as_str().expect("No DID").to_string();
    assert!(
        did.starts_with("did:plc:"),
        "DID with didType=plc should be did:plc:, got: {}",
        did
    );
}

#[tokio::test]
async fn test_external_did_web_requires_did_field() {
    let client = client();
    let handle = format!("nd{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web-external"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url().await
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "web-external without did should fail"
    );
    let body: Value = res.json().await.expect("Response was not JSON");
    assert!(
        body["message"].as_str().unwrap_or("").contains("did"),
        "Error should mention did field is required: {:?}",
        body
    );
}

pub(crate) fn signing_key_to_multibase(signing_key: &SigningKey) -> String {
    let verifying_key = signing_key.verifying_key();
    let compressed = verifying_key.to_sec1_bytes();
    let mut multicodec = vec![0xe7, 0x01];
    multicodec.extend_from_slice(&compressed);
    multibase::encode(multibase::Base::Base58Btc, &multicodec)
}

pub(crate) fn create_service_jwt(signing_key: &SigningKey, did: &str, aud: &str) -> String {
    let header = json!({"alg": "ES256K", "typ": "jwt"});
    let now = chrono::Utc::now().timestamp() as usize;
    let claims = json!({
        "iss": did,
        "sub": did,
        "aud": aud,
        "exp": now + 300,
        "iat": now,
        "lxm": "com.atproto.server.createAccount",
        "jti": uuid::Uuid::new_v4().to_string()
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string());
    let message = format!("{}.{}", header_b64, claims_b64);
    let signature: k256::ecdsa::Signature = signing_key.sign(message.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{}.{}", message, sig_b64)
}

#[tokio::test]
async fn test_did_web_byod_flow() {
    let client = client();
    let base = base_url().await;
    let mock_server = MockServer::start().await;
    let mock_uri = mock_server.uri();
    let mock_addr = mock_uri.trim_start_matches("http://");
    let unique_id = uuid::Uuid::new_v4().to_string().replace("-", "");
    let did = format!(
        "did:web:{}:byod:{}",
        mock_addr.replace(":", "%3A"),
        unique_id
    );
    let handle = format!("by{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let pds_endpoint = crate::common::pds_endpoint();
    let pds_hostname = crate::common::pds_hostname();
    let pds_did = format!("did:web:{}", pds_hostname);

    let temp_key = SigningKey::random(&mut rand::thread_rng());
    let public_key_multibase = signing_key_to_multibase(&temp_key);

    let did_doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": format!("{}#atproto", did),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": public_key_multibase
        }],
        "service": [{
            "id": "#atproto_pds",
            "type": "AtprotoPersonalDataServer",
            "serviceEndpoint": pds_endpoint
        }]
    });
    Mock::given(method("GET"))
        .and(path(format!("/byod/{}/did.json", unique_id)))
        .respond_with(ResponseTemplate::new(200).set_body_json(&did_doc))
        .mount(&mock_server)
        .await;

    let service_jwt = create_service_jwt(&temp_key, &did, &pds_did);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "did": did
    });
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .header("Authorization", format!("Bearer {}", service_jwt))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    if res.status() != StatusCode::OK {
        let body: Value = res.json().await.unwrap_or(json!({"error": "parse failed"}));
        panic!("createAccount BYOD failed: {:?}", body);
    }
    let body: Value = res.json().await.expect("Response was not JSON");
    let returned_did = body["did"].as_str().expect("No DID in response");
    assert_eq!(returned_did, did, "Returned DID should match requested DID");
    assert_eq!(
        body["verificationRequired"], true,
        "BYOD accounts should require verification"
    );

    let access_jwt = crate::common::verify_new_account(&client, returned_did).await;

    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.server.checkAccountStatus",
            base
        ))
        .bearer_auth(&access_jwt)
        .send()
        .await
        .expect("Failed to check account status");
    assert_eq!(res.status(), StatusCode::OK);
    let status: Value = res.json().await.expect("Response was not JSON");
    assert_eq!(
        status["activated"], false,
        "BYOD account should be deactivated initially"
    );

    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.identity.getRecommendedDidCredentials",
            base
        ))
        .bearer_auth(&access_jwt)
        .send()
        .await
        .expect("Failed to get recommended credentials");
    assert_eq!(res.status(), StatusCode::OK);
    let creds: Value = res.json().await.expect("Response was not JSON");
    assert!(
        creds["verificationMethods"]["atproto"].is_string(),
        "Should return PDS signing key"
    );
    let pds_signing_key = creds["verificationMethods"]["atproto"]
        .as_str()
        .expect("No atproto verification method");
    assert!(
        pds_signing_key.starts_with("did:key:"),
        "PDS signing key should be did:key format"
    );

    let res = client
        .post(format!("{}/xrpc/com.atproto.server.activateAccount", base))
        .bearer_auth(&access_jwt)
        .send()
        .await
        .expect("Failed to activate account");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "activateAccount should succeed"
    );

    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.server.checkAccountStatus",
            base
        ))
        .bearer_auth(&access_jwt)
        .send()
        .await
        .expect("Failed to check account status");
    assert_eq!(res.status(), StatusCode::OK);
    let status: Value = res.json().await.expect("Response was not JSON");
    assert_eq!(
        status["activated"], true,
        "Account should be activated after activateAccount call"
    );

    let res = client
        .post(format!("{}/xrpc/com.atproto.repo.createRecord", base))
        .bearer_auth(&access_jwt)
        .json(&json!({
            "repo": did,
            "collection": "app.bsky.feed.post",
            "record": {
                "$type": "app.bsky.feed.post",
                "text": "Hello from BYOD did:web!",
                "createdAt": chrono::Utc::now().to_rfc3339()
            }
        }))
        .send()
        .await
        .expect("Failed to create post");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "Activated BYOD account should be able to create records"
    );
}

#[tokio::test]
async fn test_did_web_can_edit_did_document() {
    let client = client();
    let base = base_url().await;
    let handle = format!("doc{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web"
    });
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    let did = body["did"].as_str().expect("No DID").to_string();
    let jwt = verify_new_account(&client, &did).await;
    let res = client
        .get(format!("{}/xrpc/_account.getDidDocument", base))
        .bearer_auth(&jwt)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    assert!(
        body["didDocument"].is_object(),
        "Should return DID document"
    );
    assert_eq!(
        body["didDocument"]["id"], did,
        "DID document should have correct id"
    );
    let res = client
        .post(format!("{}/xrpc/_account.updateDidDocument", base))
        .bearer_auth(&jwt)
        .json(&json!({
            "alsoKnownAs": ["at://custom.handle.test"]
        }))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "Non-migrated did:web user should be able to update DID document"
    );
    let body: Value = res.json().await.expect("Response was not JSON");
    assert!(body["success"].as_bool().unwrap_or(false));
    let also_known_as = body["didDocument"]["alsoKnownAs"]
        .as_array()
        .expect("alsoKnownAs should be array");
    assert!(
        also_known_as
            .iter()
            .any(|v| v.as_str() == Some("at://custom.handle.test")),
        "alsoKnownAs should contain custom entry"
    );
}

#[tokio::test]
async fn test_deactivate_account_basic() {
    let client = client();
    let base = base_url().await;
    let handle = format!("dea{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let payload = json!({
        "handle": handle,
        "email": format!("{}@example.com", handle),
        "password": "Testpass123!",
        "didType": "web"
    });
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    let did = body["did"].as_str().expect("No DID").to_string();
    let jwt = verify_new_account(&client, &did).await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.deactivateAccount",
            base
        ))
        .bearer_auth(&jwt)
        .json(&json!({}))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let res = client
        .get(format!("{}/xrpc/com.atproto.server.getSession", base))
        .bearer_auth(&jwt)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not JSON");
    assert_eq!(body["active"], false, "Account should be deactivated");
    assert_eq!(
        body["status"], "deactivated",
        "Status should be 'deactivated'"
    );
}
