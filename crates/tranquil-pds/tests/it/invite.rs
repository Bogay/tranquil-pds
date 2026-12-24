use crate::common::*;
use futures::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub(crate) async fn xrpc_post(
    client: &reqwest::Client,
    jwt: &str,
    method: &str,
    payload: Value,
) -> (StatusCode, Value) {
    let res = client
        .post(format!("{}/xrpc/{}", base_url().await, method))
        .bearer_auth(jwt)
        .json(&payload)
        .send()
        .await
        .expect("Failed to send request");
    let status = res.status();
    (status, res.json().await.unwrap_or(Value::Null))
}

pub(crate) async fn create_code(
    client: &reqwest::Client,
    admin_jwt: &str,
    payload: Value,
) -> String {
    let (status, body) = xrpc_post(
        client,
        admin_jwt,
        "com.atproto.server.createInviteCode",
        payload,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["code"].as_str().unwrap().to_string()
}

pub(crate) async fn sign_up_with(client: &reqwest::Client, code: &str) {
    let handle = format!("u{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let signup = client
        .post(format!(
            "{}/xrpc/com.atproto.server.createAccount",
            base_url().await
        ))
        .json(&json!({
            "handle": handle,
            "email": format!("{handle}@nel.pet"),
            "password": "Testpass123!",
            "inviteCode": code,
        }))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(signup.status(), StatusCode::OK);
}

async fn account_codes(client: &reqwest::Client, jwt: &str, query: &[(&str, &str)]) -> Vec<Value> {
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.server.getAccountInviteCodes",
            base_url().await
        ))
        .bearer_auth(jwt)
        .query(query)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response wasn't valid JSON");
    body["codes"].as_array().unwrap().clone()
}

fn codes_of(codes: &[Value]) -> BTreeSet<String> {
    codes
        .iter()
        .map(|c| c["code"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn code_should_be_hostname_and_two_base32_groups() {
    let client = client();
    let (access_jwt, _did) = create_admin_account_and_login(&client).await;
    let code = create_code(&client, &access_jwt, json!({ "useCount": 5 })).await;
    let prefix = format!(
        "{}-",
        tranquil_config::get().server.hostname.replace('.', "-")
    );
    let token = code
        .strip_prefix(&prefix)
        .unwrap_or_else(|| panic!("{code} doesn't start with {prefix}"));
    let segments: Vec<&str> = token.split('-').collect();
    assert_eq!(segments.len(), 2, "{code}");
    assert!(
        segments.iter().all(|s| s.len() == 5
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))),
        "{code}"
    );
}

#[tokio::test]
async fn we_should_return_invalid_request_for_zero_use_count() {
    let client = client();
    let (access_jwt, _did) = create_admin_account_and_login(&client).await;
    let (status, body) = xrpc_post(
        &client,
        &access_jwt,
        "com.atproto.server.createInviteCode",
        json!({ "useCount": 0 }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "InvalidRequest");
}

#[tokio::test]
async fn caller_should_get_unaddressed_batch() {
    let client = client();
    let (access_jwt, did) = create_admin_account_and_login(&client).await;
    let (status, body) = xrpc_post(
        &client,
        &access_jwt,
        "com.atproto.server.createInviteCodes",
        json!({ "useCount": 2, "codeCount": 3 }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let codes = body["codes"].as_array().unwrap();
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0]["account"], did);
    assert_eq!(codes[0]["codes"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn every_listed_account_should_get_codes() {
    let client = client();
    let (access_jwt1, did1) = create_admin_account_and_login(&client).await;
    let (_access_jwt2, did2) = create_account_and_login(&client).await;
    let (status, body) = xrpc_post(
        &client,
        &access_jwt1,
        "com.atproto.server.createInviteCodes",
        json!({ "useCount": 1, "codeCount": 2, "forAccounts": [did1, did2] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let codes = body["codes"].as_array().unwrap();
    let accounts: BTreeSet<&str> = codes
        .iter()
        .map(|c| c["account"].as_str().unwrap())
        .collect();
    assert_eq!(accounts, BTreeSet::from([did1.as_str(), did2.as_str()]));
    assert!(
        codes
            .iter()
            .all(|c| c["codes"].as_array().unwrap().len() == 2)
    );
}

#[tokio::test]
async fn user_should_see_own_codes() {
    let client = client();
    let (admin_jwt, _admin_did) = create_admin_account_and_login(&client).await;
    let (user_jwt, user_did) = create_account_and_login(&client).await;
    let code = create_code(
        &client,
        &admin_jwt,
        json!({ "useCount": 5, "forAccount": user_did }),
    )
    .await;

    let codes = account_codes(&client, &user_jwt, &[]).await;
    let listed = codes
        .iter()
        .find(|c| c["code"] == code.as_str())
        .unwrap_or_else(|| panic!("{code} not listed"));
    assert_eq!(listed["available"], 5);
    assert_eq!(listed["disabled"], false);
    assert_eq!(listed["uses"], json!([]));
    assert!(listed["createdAt"].is_string());
    assert_eq!(listed["forAccount"], user_did);
    assert_eq!(listed["createdBy"], "admin");
}

#[tokio::test]
async fn we_should_return_auth_required_to_anon_caller() {
    let client = client();
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.server.getAccountInviteCodes",
            base_url().await
        ))
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body: Value = res.json().await.expect("Response wasn't valid JSON");
    assert_eq!(body["error"], "AuthenticationRequired");
}

#[tokio::test]
async fn user_should_be_able_to_hide_spent_codes() {
    let client = client();
    let (admin_jwt, _admin_did) = create_admin_account_and_login(&client).await;
    let (user_jwt, user_did) = create_account_and_login(&client).await;
    let spent = create_code(
        &client,
        &admin_jwt,
        json!({ "useCount": 1, "forAccount": user_did }),
    )
    .await;
    let fresh = create_code(
        &client,
        &admin_jwt,
        json!({ "useCount": 1, "forAccount": user_did }),
    )
    .await;
    sign_up_with(&client, &spent).await;

    let with_used = codes_of(&account_codes(&client, &user_jwt, &[]).await);
    assert!(
        with_used.contains(&spent) && with_used.contains(&fresh),
        "{with_used:?}"
    );

    let without_used =
        codes_of(&account_codes(&client, &user_jwt, &[("includeUsed", "false")]).await);
    assert!(!without_used.contains(&spent), "{without_used:?}");
    assert!(without_used.contains(&fresh), "{without_used:?}");
}

#[tokio::test]
async fn we_should_treat_partly_used_codes_as_unused() {
    let client = client();
    let (admin_jwt, _admin_did) = create_admin_account_and_login(&client).await;
    let (user_jwt, user_did) = create_account_and_login(&client).await;
    let code = create_code(
        &client,
        &admin_jwt,
        json!({ "useCount": 3, "forAccount": user_did }),
    )
    .await;

    futures::stream::iter(0..2)
        .for_each(|_| sign_up_with(&client, &code))
        .await;

    let without_used =
        codes_of(&account_codes(&client, &user_jwt, &[("includeUsed", "false")]).await);
    assert!(
        without_used.contains(&code),
        "partly used {code} is missing from {without_used:?}"
    );
}

#[tokio::test]
async fn disabled_codes_should_be_hidden() {
    let client = client();
    let (admin_jwt, admin_did) = create_admin_account_and_login(&client).await;
    let kept = create_code(
        &client,
        &admin_jwt,
        json!({ "useCount": 5, "forAccount": admin_did }),
    )
    .await;
    let disabled = create_code(
        &client,
        &admin_jwt,
        json!({ "useCount": 5, "forAccount": admin_did }),
    )
    .await;

    let (status, body) = xrpc_post(
        &client,
        &admin_jwt,
        "com.atproto.admin.disableInviteCodes",
        json!({ "codes": [disabled] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let listed = codes_of(&account_codes(&client, &admin_jwt, &[]).await);
    assert!(listed.contains(&kept), "{listed:?}");
    assert!(
        !listed.contains(&disabled),
        "disabled {disabled} is still listed"
    );
}
