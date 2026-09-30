use crate::helpers::verify_new_account;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tranquil_db_traits::{CommsChannel, CommsMessageType};

#[tokio::test]
async fn test_request_password_reset_creates_code() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let repos = crate::common::get_test_repos().await;
    let handle = format!("pr{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@example.com", handle);
    let payload = json!({
        "handle": handle,
        "email": email,
        "password": "Oldpass123!"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": email}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::OK);
    let info = repos
        .user
        .get_password_reset_info(&email)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    assert!(info.code.is_some());
    assert!(info.expires_at.is_some());
    // The stored code is normalized: uppercase base32, 10 chars, no hyphen.
    // The hyphenated display form only appears in the email.
    let code = info.code.unwrap();
    assert!(!code.contains('-'));
    assert_eq!(code.len(), 10);
    assert_eq!(code, code.to_uppercase());
}

#[tokio::test]
async fn test_request_password_reset_unknown_email_returns_ok() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": "nonexistent@example.com"}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn need_email_to_be_verified_for_reset_code_thing_to_be_sent() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let repos = crate::common::get_test_repos().await;
    let handle = format!("prv{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@nel.pet", handle);
    let create = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url
        ))
        .json(&json!({
            "handle": handle,
            "email": email,
            "password": "Oldpass123!"
        }))
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(create.status(), StatusCode::OK);
    let body: Value = create.json().await.unwrap();
    let did = tranquil_types::Did::new(body["did"].as_str().unwrap()).unwrap();
    let user_id = crate::common::user_id_of(repos, &did).await;

    let request = |email: String| {
        let client = &client;
        let base_url = &base_url;
        async move {
            client
                .post(format!(
                    "{}/xrpc/com.atproto.server.requestPasswordReset",
                    base_url
                ))
                .json(&json!({"email": email}))
                .send()
                .await
                .expect("Failed to request password reset")
        }
    };

    assert_eq!(request(email.clone()).await.status(), StatusCode::OK);
    assert_eq!(
        repos
            .infra
            .count_comms_by_type(user_id, CommsMessageType::PasswordReset)
            .await
            .expect("count failed"),
        0,
        "unverified email shouldn't even get a reset code sent"
    );

    repos
        .user
        .set_channel_verified(&did, CommsChannel::Email)
        .await
        .expect("verify email");
    assert_eq!(request(email).await.status(), StatusCode::OK);
    assert_eq!(
        repos
            .infra
            .count_comms_by_type(user_id, CommsMessageType::PasswordReset)
            .await
            .expect("count failed"),
        1,
        "verified email should indeed get reset code"
    );
}

#[tokio::test]
async fn test_reset_password_with_valid_token() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let repos = crate::common::get_test_repos().await;
    let handle = format!("pr2{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@example.com", handle);
    let old_password = "Oldpass123!";
    let new_password = "Newpass456!";
    let payload = json!({
        "handle": handle,
        "email": email,
        "password": old_password
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    let did = body["did"].as_str().unwrap();
    let _ = verify_new_account(&client, did).await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": email}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::OK);
    let info = repos
        .user
        .get_password_reset_info(&email)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    let stored = info.code.expect("No reset code");
    // Submit a variant a user might actually type: lowercased, with the display
    // hyphen re-inserted. Normalization must still accept it.
    let token = format!("{}-{}", &stored[0..5], &stored[5..10]).to_lowercase();
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.resetPassword",
            base_url
        ))
        .json(&json!({
            "token": token,
            "password": new_password
        }))
        .send()
        .await
        .expect("Failed to reset password");
    assert_eq!(res.status(), StatusCode::OK);
    let info = repos
        .user
        .get_password_reset_info(&email)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    assert!(info.code.is_none());
    assert!(info.expires_at.is_none());
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createSession",
            base_url
        ))
        .json(&json!({
            "identifier": handle,
            "password": new_password
        }))
        .send()
        .await
        .expect("Failed to login");
    assert_eq!(res.status(), StatusCode::OK);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createSession",
            base_url
        ))
        .json(&json!({
            "identifier": handle,
            "password": old_password
        }))
        .send()
        .await
        .expect("Failed to login attempt");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_reset_password_with_invalid_token() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.resetPassword",
            base_url
        ))
        .json(&json!({
            "token": "invalid-token",
            "password": "Newpass123!"
        }))
        .send()
        .await
        .expect("Failed to reset password");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body: Value = res.json().await.expect("Invalid JSON");
    assert_eq!(body["error"], "InvalidToken");
}

#[tokio::test]
async fn test_reset_password_with_expired_token() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let repos = crate::common::get_test_repos().await;
    let handle = format!("pr3{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@example.com", handle);
    let payload = json!({
        "handle": handle,
        "email": email,
        "password": "Oldpass123!"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": email}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::OK);
    let info = repos
        .user
        .get_password_reset_info(&email)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    let token = info.code.expect("No reset code");
    repos
        .user
        .expire_password_reset_code(&email)
        .await
        .expect("Failed to expire token");
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.resetPassword",
            base_url
        ))
        .json(&json!({
            "token": token,
            "password": "Newpass123!"
        }))
        .send()
        .await
        .expect("Failed to reset password");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("Invalid JSON");
    assert_eq!(body["error"], "ExpiredToken");
}

#[tokio::test]
async fn test_reset_password_invalidates_sessions() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let repos = crate::common::get_test_repos().await;
    let handle = format!("pr4{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@example.com", handle);
    let payload = json!({
        "handle": handle,
        "email": email,
        "password": "Oldpass123!"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Invalid JSON");
    let did = body["did"].as_str().expect("No did");
    let original_token = verify_new_account(&client, did).await;
    let res = client
        .get(format!("{}/xrpc/com.atproto.server.getSession", base_url))
        .bearer_auth(&original_token)
        .send()
        .await
        .expect("Failed to get session");
    assert_eq!(res.status(), StatusCode::OK);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": email}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::OK);
    let info = repos
        .user
        .get_password_reset_info(&email)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    let token = info.code.expect("No reset code");
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.resetPassword",
            base_url
        ))
        .json(&json!({
            "token": token,
            "password": "Newpass123!"
        }))
        .send()
        .await
        .expect("Failed to reset password");
    assert_eq!(res.status(), StatusCode::OK);
    let res = client
        .get(format!("{}/xrpc/com.atproto.server.getSession", base_url))
        .bearer_auth(&original_token)
        .send()
        .await
        .expect("Failed to get session");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_request_password_reset_empty_email() {
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": ""}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("Invalid JSON");
    assert_eq!(body["error"], "InvalidRequest");
}

#[tokio::test]
async fn test_reset_password_creates_notification() {
    let repos = crate::common::get_test_repos().await;
    let client = crate::common::client();
    let base_url = crate::common::base_url().await;
    let handle = format!("pr5{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let email = format!("{}@example.com", handle);
    let payload = json!({
        "handle": handle,
        "email": email,
        "password": "Oldpass123!"
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url
        ))
        .json(&payload)
        .send()
        .await
        .expect("Failed to create account");
    assert_eq!(res.status(), StatusCode::OK);
    let user = repos
        .user
        .get_by_email(&email)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    repos
        .user
        .set_channel_verified(&user.did, CommsChannel::Email)
        .await
        .expect("verify email");
    let initial_count = repos
        .infra
        .count_comms_by_type(user.id, CommsMessageType::PasswordReset)
        .await
        .expect("Failed to count");
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.requestPasswordReset",
            base_url
        ))
        .json(&json!({"email": email}))
        .send()
        .await
        .expect("Failed to request password reset");
    assert_eq!(res.status(), StatusCode::OK);
    let final_count = repos
        .infra
        .count_comms_by_type(user.id, CommsMessageType::PasswordReset)
        .await
        .expect("Failed to count");
    assert_eq!(final_count - initial_count, 1);
    let comms = repos
        .infra
        .get_latest_comms_for_user(user.id, CommsMessageType::PasswordReset, 1)
        .await
        .expect("Failed to fetch comms");
    let body = comms
        .first()
        .expect("reset notification is in queue")
        .body
        .clone();
    assert!(
        body.contains("expire in 10 minutes"),
        "token TTL announcement: {body}"
    );
}
