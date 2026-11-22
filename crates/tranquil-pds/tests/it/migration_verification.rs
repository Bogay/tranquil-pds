use crate::common::{
    base_url, client, get_test_repos, newest_comms_token, pds_endpoint, pds_hostname, user_id_of,
};
use k256::ecdsa::SigningKey;
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use tranquil_db_traits::{CommsChannel, CommsMessageType};
use tranquil_types::{Did, Handle};

async fn post_resend(client: &Client, did: &str) -> (StatusCode, Value) {
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.resendVerification",
            base_url().await
        ))
        .json(&json!({"did": did}))
        .send()
        .await
        .expect("Failed to resend verification");
    (res.status(), res.json().await.expect("Invalid JSON"))
}

async fn post_verify_token(client: &Client, token: &str, identifier: &str) -> (StatusCode, Value) {
    let res = client
        .post(format!("{}/xrpc/_account.verifyToken", base_url().await))
        .json(&json!({"token": token, "identifier": identifier}))
        .send()
        .await
        .expect("Failed to verify the token");
    (res.status(), res.json().await.expect("Invalid JSON"))
}

async fn email_comms_count(repos: &tranquil_db::Repositories, user_id: uuid::Uuid) -> i64 {
    repos
        .infra
        .count_comms_by_type(user_id, CommsMessageType::EmailVerification)
        .await
        .expect("failed to count comms")
}

#[tokio::test]
async fn test_migration_account_verification_flow() {
    let client = client();
    let base = base_url().await;
    let handle = format!("mv{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@nel.pet", handle);
    let did = format!("did:plc:{}", uuid::Uuid::new_v4().simple());
    let signing_key = SigningKey::random(&mut rand::thread_rng());
    let did_key = format!(
        "did:key:{}",
        crate::did_web::signing_key_to_multibase(&signing_key)
    );
    let plc = std::env::var("PLC_DIRECTORY_URL").expect("PLC_DIRECTORY_URL not set");
    let res = client.post(format!("{}/{}", plc, did))
        .json(&json!({"rotationKeys": [did_key.clone()], "verificationMethods": {"atproto": did_key}, "alsoKnownAs": [format!("at://{}", handle)],
            "services": {"atproto_pds": {"type": "AtprotoPersonalDataServer", "endpoint": pds_endpoint()}}}))
        .send().await.expect("Failed to register the DID with the PLC directory");
    assert_eq!(res.status(), StatusCode::OK);
    let pds_did = format!("did:web:{}", pds_hostname());
    let service_jwt = crate::did_web::create_service_jwt(&signing_key, &did, &pds_did);
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .header("Authorization", format!("Bearer {}", service_jwt))
        .json(&json!({"handle": handle, "email": email, "password": "Testpass123!", "did": did}))
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Invalid JSON");
    assert_eq!(body["verificationRequired"], true);
    let access_jwt = body["accessJwt"]
        .as_str()
        .expect("No accessJwt")
        .to_string();
    let repos = get_test_repos().await;
    let parsed_did = Did::new(did.clone()).unwrap();
    let user_id = user_id_of(repos, &parsed_did).await;
    assert!(
        repos
            .user
            .get_by_did(&parsed_did)
            .await
            .expect("failed to look up user")
            .expect("user not found")
            .deactivated_at
            .is_some(),
        "A fresh migration account should be deactivated"
    );
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.confirmEmail", base))
        .bearer_auth(&access_jwt)
        .json(&json!({"email": email,
            "token": newest_comms_token(&did, CommsMessageType::MigrationVerification).await}))
        .send()
        .await
        .expect("Failed to confirm email with the migration token");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body: Value = res.json().await.expect("Invalid JSON");
    assert_eq!(body["error"], "InvalidToken");
    assert_eq!(post_resend(&client, &did).await.0, StatusCode::OK);
    assert_eq!(email_comms_count(repos, user_id).await, 1);
    let token = newest_comms_token(&did, CommsMessageType::EmailVerification).await;
    let (status, body) = post_verify_token(&client, &token, &email).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["purpose"], "signup");
    let token = newest_comms_token(&did, CommsMessageType::MigrationVerification).await;
    let (status, body) = post_verify_token(&client, &token, &email).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["purpose"], "migration");
    assert_eq!(body["channel"], "email");
    let row = repos
        .user
        .get_resend_verification_by_did(&parsed_did)
        .await
        .expect("failed to load the verification row")
        .expect("verification row not found");
    assert!(row.channel_verification.email);
    let unknown_did = format!("did:plc:{}", uuid::Uuid::new_v4().simple());
    assert_eq!(post_resend(&client, &unknown_did).await.0, StatusCode::OK);
    assert_eq!(post_resend(&client, &did).await.0, StatusCode::OK);
    assert_eq!(email_comms_count(repos, user_id).await, 1);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestEmailConfirmation",
            base
        ))
        .bearer_auth(&access_jwt)
        .send()
        .await
        .expect("Failed to request email confirmation");
    assert_eq!(res.status(), StatusCode::OK);
    let token = newest_comms_token(&did, CommsMessageType::EmailVerification).await;
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.confirmEmail", base))
        .bearer_auth(&access_jwt)
        .json(&json!({"email": email, "token": token}))
        .send()
        .await
        .expect("Failed to confirm email");
    assert_eq!(res.status(), StatusCode::OK);
    let new_handle = Handle::new(format!(
        "mv{}.test",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    ))
    .unwrap();
    let input = tranquil_db_traits::MigrationReactivationInput {
        did: parsed_did.clone(),
        new_handle,
        new_email: Some(email.clone()),
        new_discord_username: Some("whelk_herder".to_string()),
        new_telegram_username: None,
        new_signal_username: None,
        new_preferred_channel: CommsChannel::Discord,
    };
    repos
        .user
        .reactivate_migration_account(&input)
        .await
        .expect("failed to reactivate the migration account");
    let row = repos
        .user
        .get_resend_verification_by_did(&parsed_did)
        .await
        .expect("failed to load the verification row")
        .expect("verification row not found");
    assert_eq!(row.channel, CommsChannel::Discord);
    assert_eq!(row.discord_username.as_deref(), Some("whelk_herder"));
    assert!(!row.channel_verification.has_any_verified());
    let res = client
        .post(format!("{}/xrpc/com.atproto.server.createAccount", base))
        .json(
            &json!({"handle": format!("ms{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            "password": "Testpass123!", "verificationChannel": "signal",
            "signalUsername": "whelk.42"}),
        )
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Invalid JSON");
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestEmailConfirmation",
            base
        ))
        .bearer_auth(body["accessJwt"].as_str().expect("No accessJwt"))
        .send()
        .await
        .expect("Failed to request email confirmation");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("Invalid JSON");
    assert_eq!(body["error"], "InvalidRequest");
    assert_eq!(body["message"], "account doesn't have an email address");
}
