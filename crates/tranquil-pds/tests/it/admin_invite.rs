use crate::common::*;
use crate::invite::{create_code, sign_up_with, xrpc_post};
use futures::StreamExt;
use reqwest::StatusCode;
use serde_json::{Value, json};

async fn list_codes(client: &reqwest::Client, jwt: &str, limit: &str) -> Value {
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.admin.getInviteCodes",
            base_url().await
        ))
        .bearer_auth(jwt)
        .query(&[("limit", limit)])
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    res.json().await.expect("Response wasn't valid JSON")
}

fn listed<'a>(body: &'a Value, code: &str) -> &'a Value {
    body["codes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["code"] == code)
        .unwrap_or_else(|| panic!("{code} not listed"))
}

#[tokio::test]
async fn admin_should_see_new_codes() {
    let client = client();
    let (access_jwt, _did) = create_admin_account_and_login(&client).await;
    let code = create_code(&client, &access_jwt, json!({ "useCount": 3 })).await;
    let body = list_codes(&client, &access_jwt, "500").await;
    let listed = listed(&body, &code);
    assert_eq!(listed["available"], 3);
    assert_eq!(listed["disabled"], false);
}

#[tokio::test]
async fn we_should_record_creator_and_recipient() {
    let client = client();
    let _other_admin = create_admin_account_and_login(&client).await;
    let (access_jwt, admin_did) = create_admin_account_and_login(&client).await;
    let (_, user_did) = create_account_and_login(&client).await;
    let single = create_code(
        &client,
        &access_jwt,
        json!({ "useCount": 2, "forAccount": user_did }),
    )
    .await;
    let (status, batch) = xrpc_post(
        &client,
        &access_jwt,
        "com.atproto.server.createInviteCodes",
        json!({ "useCount": 2, "codeCount": 1, "forAccounts": [user_did] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{batch}");
    let batched = batch["codes"][0]["codes"][0].as_str().unwrap();
    let body = list_codes(&client, &access_jwt, "500").await;
    [single.as_str(), batched].iter().for_each(|code| {
        let listed = listed(&body, code);
        assert_eq!(listed["forAccount"], user_did, "{listed}");
        assert_eq!(listed["createdBy"], admin_did, "{listed}");
    });
}

#[tokio::test]
async fn admin_should_still_see_codes_of_deleted_creator() {
    let client = client();
    let (creator_jwt, creator_did) = create_admin_account_and_login(&client).await;
    let (deleter_jwt, _) = create_admin_account_and_login(&client).await;
    let (_, user_did) = create_account_and_login(&client).await;
    let code = create_code(
        &client,
        &creator_jwt,
        json!({ "useCount": 2, "forAccount": user_did }),
    )
    .await;
    sign_up_with(&client, &code).await;
    let (status, body) = xrpc_post(
        &client,
        &deleter_jwt,
        "com.atproto.admin.deleteAccount",
        json!({ "did": creator_did }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body = list_codes(&client, &deleter_jwt, "500").await;
    let listed = listed(&body, &code);
    assert_eq!(listed["forAccount"], user_did, "{listed}");
    assert_eq!(listed["createdBy"], "admin", "{listed}");
    assert_eq!(listed["available"], 2, "{listed}");
    assert_eq!(listed["uses"].as_array().map(Vec::len), Some(1), "{listed}");
}

#[tokio::test]
async fn admin_should_page_through_codes() {
    let client = client();
    let (access_jwt, _did) = create_admin_account_and_login(&client).await;
    futures::stream::iter(0..5)
        .for_each(|_| async {
            create_code(&client, &access_jwt, json!({ "useCount": 1 })).await;
        })
        .await;
    let body = list_codes(&client, &access_jwt, "2").await;
    assert_eq!(body["codes"].as_array().unwrap().len(), 2);
    assert!(body["cursor"].is_string(), "{body}");
}

#[tokio::test]
async fn we_should_return_account_not_found_when_toggling_unknown_account() {
    let client = client();
    let (access_jwt, _did) = create_admin_account_and_login(&client).await;
    futures::stream::iter([
        "com.atproto.admin.disableAccountInvites",
        "com.atproto.admin.enableAccountInvites",
    ])
    .for_each(|method| {
        let client = client.clone();
        let access_jwt = access_jwt.clone();
        async move {
            let (status, body) = xrpc_post(
                &client,
                &access_jwt,
                method,
                json!({ "account": "did:plc:nonexistent" }),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
            assert_eq!(body["error"], "AccountNotFound", "{method}");
        }
    })
    .await;
}

#[tokio::test]
async fn admin_should_toggle_account_invites() {
    let client = client();
    let (access_jwt, _) = create_admin_account_and_login(&client).await;
    let (_, user_did) = create_account_and_login(&client).await;

    let invites_disabled = |client: reqwest::Client, jwt: String, did: String| async move {
        let res = client
            .get(format!(
                "{}/xrpc/com.atproto.admin.getAccountInfo",
                base_url().await
            ))
            .bearer_auth(&jwt)
            .query(&[("did", did.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        res.json::<Value>().await.unwrap()["invitesDisabled"].clone()
    };

    assert_eq!(
        invites_disabled(client.clone(), access_jwt.clone(), user_did.clone()).await,
        false
    );

    futures::stream::iter([
        ("com.atproto.admin.disableAccountInvites", true),
        ("com.atproto.admin.enableAccountInvites", false),
    ])
    .for_each(|(method, expected)| {
        let client = client.clone();
        let access_jwt = access_jwt.clone();
        let user_did = user_did.clone();
        async move {
            let (status, body) =
                xrpc_post(&client, &access_jwt, method, json!({ "account": user_did })).await;
            assert_eq!(status, StatusCode::OK, "{method}: {body}");
            assert_eq!(
                invites_disabled(client, access_jwt, user_did).await,
                expected,
                "{method}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn admin_should_disable_codes_individually() {
    let client = client();
    let (access_jwt, admin_did) = create_admin_account_and_login(&client).await;
    let code = create_code(
        &client,
        &access_jwt,
        json!({ "useCount": 5, "forAccount": admin_did }),
    )
    .await;
    let (status, _) = xrpc_post(
        &client,
        &access_jwt,
        "com.atproto.admin.disableInviteCodes",
        json!({ "codes": [code] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let body = list_codes(&client, &access_jwt, "500").await;
    assert_eq!(listed(&body, &code)["disabled"], true);
}

#[tokio::test]
async fn admin_should_disable_codes_per_account() {
    let client = client();
    let (access_jwt, _) = create_admin_account_and_login(&client).await;
    let (_, did) = create_account_and_login(&client).await;
    let created: Vec<String> = futures::stream::iter(0..3)
        .then(|_| {
            create_code(
                &client,
                &access_jwt,
                json!({ "useCount": 1, "forAccount": did }),
            )
        })
        .collect()
        .await;
    let (status, _) = xrpc_post(
        &client,
        &access_jwt,
        "com.atproto.admin.disableInviteCodes",
        json!({ "accounts": [did] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let body = list_codes(&client, &access_jwt, "500").await;
    assert!(
        created
            .iter()
            .all(|code| listed(&body, code)["disabled"] == true),
        "{body}"
    );
}
