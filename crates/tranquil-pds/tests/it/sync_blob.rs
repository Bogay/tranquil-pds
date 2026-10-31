use crate::common::*;
use reqwest::StatusCode;
use reqwest::header;
use serde_json::{Value, json};

#[tokio::test]
async fn test_list_blobs_success() {
    let client = client();
    let (access_jwt, did) = create_account_and_login(&client).await;
    let unique_content = format!("test blob content {}", uuid::Uuid::new_v4());
    let blob_res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.uploadBlob",
            base_url().await
        ))
        .header(header::CONTENT_TYPE, "text/plain")
        .bearer_auth(&access_jwt)
        .body(unique_content)
        .send()
        .await
        .expect("Failed to upload blob");
    assert_eq!(blob_res.status(), StatusCode::OK);
    let blob_body: Value = blob_res.json().await.expect("Response was not valid JSON");
    reference_blob(&client, &did, &access_jwt, &blob_body["blob"]).await;
    let params = [("did", did.as_str())];
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.sync.listBlobs",
            base_url().await
        ))
        .query(&params)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.expect("Response was not valid JSON");
    assert!(body["cids"].is_array());
    let cids = body["cids"].as_array().unwrap();
    assert!(!cids.is_empty());
}

#[tokio::test]
async fn test_list_blobs_not_found() {
    let client = client();
    let params = [("did", "did:plc:nonexistent12345")];
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.sync.listBlobs",
            base_url().await
        ))
        .query(&params)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("Response was not valid JSON");
    assert_eq!(body["error"], "RepoNotFound");
}

#[tokio::test]
async fn test_get_blob_success() {
    let client = client();
    let (access_jwt, did) = create_account_and_login(&client).await;
    let blob_content = "test blob for get_blob";
    let blob_res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.uploadBlob",
            base_url().await
        ))
        .header(header::CONTENT_TYPE, "text/plain")
        .bearer_auth(&access_jwt)
        .body(blob_content)
        .send()
        .await
        .expect("Failed to upload blob");
    assert_eq!(blob_res.status(), StatusCode::OK);
    let blob_body: Value = blob_res.json().await.expect("Response was not valid JSON");
    reference_blob(&client, &did, &access_jwt, &blob_body["blob"]).await;
    let cid = blob_body["blob"]["ref"]["$link"].as_str().expect("No CID");
    let params = [("did", did.as_str()), ("cid", cid)];
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.sync.getBlob",
            base_url().await
        ))
        .query(&params)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok()),
        Some("text/plain")
    );
    let body = res.text().await.expect("Failed to get body");
    assert_eq!(body, blob_content);
}

#[tokio::test]
async fn test_get_blob_not_found() {
    let client = client();
    let (_, did) = create_account_and_login(&client).await;
    let params = [
        ("did", did.as_str()),
        (
            "cid",
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        ),
    ];
    let res = client
        .get(format!(
            "{}/xrpc/com.atproto.sync.getBlob",
            base_url().await
        ))
        .query(&params)
        .send()
        .await
        .expect("Failed to send request");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body: Value = res.json().await.expect("Response was not valid JSON");
    assert_eq!(body["error"], "BlobNotFound");
}

#[tokio::test]
async fn test_create_record_rejects_taken_down_blob() {
    let client = client();
    let (access_jwt, did) = create_account_and_login(&client).await;
    let blob_res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.uploadBlob",
            base_url().await
        ))
        .header(header::CONTENT_TYPE, "text/plain")
        .bearer_auth(&access_jwt)
        .body(format!("taken down blob {}", uuid::Uuid::new_v4()))
        .send()
        .await
        .expect("Failed to upload blob");
    assert_eq!(blob_res.status(), StatusCode::OK);
    let blob_body: Value = blob_res.json().await.expect("Response was not valid JSON");
    let (admin_jwt, _) = create_admin_account_and_login(&client).await;
    let takedown_res = client
        .post(format!(
            "{}/xrpc/com.atproto.admin.updateSubjectStatus",
            base_url().await
        ))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "subject": {
                "$type": "com.atproto.admin.defs#repoBlobRef",
                "did": did,
                "cid": blob_body["blob"]["ref"]["$link"]
            },
            "takedown": { "applied": true, "ref": "mod-1" }
        }))
        .send()
        .await
        .expect("Failed to send takedown request");
    assert_eq!(takedown_res.status(), StatusCode::OK);
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(&access_jwt)
        .json(&json!({
            "repo": did,
            "collection": "com.example.blob.ref",
            "record": { "$type": "com.example.blob.ref", "blob": blob_body["blob"] }
        }))
        .send()
        .await
        .expect("Failed to send createRecord");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("Response was not valid JSON");
    assert_eq!(body["error"], "BlobNotFound");
}

#[tokio::test]
async fn test_get_blob_not_found_after_record_deleted() {
    let client = client();
    let (access_jwt, did) = create_account_and_login(&client).await;
    let base = base_url().await;
    let collection = "com.example.blob.ref";

    let blob_res = client
        .post(format!("{}/xrpc/com.atproto.repo.uploadBlob", base))
        .header(header::CONTENT_TYPE, "text/plain")
        .bearer_auth(&access_jwt)
        .body(format!("deleted reference {}", uuid::Uuid::new_v4()))
        .send()
        .await
        .expect("Failed to upload blob");
    assert_eq!(blob_res.status(), StatusCode::OK);
    let blob_body: Value = blob_res.json().await.expect("Response was not valid JSON");
    let cid = blob_body["blob"]["ref"]["$link"].as_str().unwrap();

    let create_res = client
        .post(format!("{}/xrpc/com.atproto.repo.createRecord", base))
        .bearer_auth(&access_jwt)
        .json(&json!({
            "repo": did,
            "collection": collection,
            "record": { "$type": collection, "blob": blob_body["blob"] }
        }))
        .send()
        .await
        .expect("Failed to send createRecord");
    assert_eq!(create_res.status(), StatusCode::OK);
    let create_body: Value = create_res
        .json()
        .await
        .expect("Response was not valid JSON");
    let rkey = create_body["uri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap();

    let params = [("did", did.as_str()), ("cid", cid)];
    let get_blob_url = format!("{}/xrpc/com.atproto.sync.getBlob", base);
    let before = client
        .get(&get_blob_url)
        .query(&params)
        .send()
        .await
        .expect("Failed to send getBlob");
    assert_eq!(before.status(), StatusCode::OK);

    let delete_res = client
        .post(format!("{}/xrpc/com.atproto.repo.deleteRecord", base))
        .bearer_auth(&access_jwt)
        .json(&json!({ "repo": did, "collection": collection, "rkey": rkey }))
        .send()
        .await
        .expect("Failed to send deleteRecord");
    assert_eq!(delete_res.status(), StatusCode::OK);

    let after = client
        .get(&get_blob_url)
        .query(&params)
        .send()
        .await
        .expect("Failed to send getBlob");
    assert_eq!(after.status(), StatusCode::NOT_FOUND);
    let body: Value = after.json().await.expect("Response was not valid JSON");
    assert_eq!(body["error"], "BlobNotFound");
}
