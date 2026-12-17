use crate::common::*;
use crate::helpers::set_account_takedown;
use reqwest::{Response, StatusCode, header};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client() -> reqwest::Client {
    cookieless_client()
}

fn header_of(res: &Response, name: header::HeaderName) -> Option<&str> {
    res.headers().get(name).and_then(|v| v.to_str().ok())
}

#[tokio::test]
async fn public_reads_revalidate_against_their_content() {
    let client = client();
    let url = format!(
        "{}/xrpc/com.atproto.server.describeServer",
        base_url().await
    );
    let first = client.get(&url).send().await.unwrap();
    assert_eq!(
        header_of(&first, header::CACHE_CONTROL),
        Some("public, no-cache")
    );
    let etag = header_of(&first, header::ETAG).unwrap().to_string();

    let again = client
        .head(&url)
        .header(header::IF_NONE_MATCH, &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(header_of(&again, header::ETAG), Some(etag.as_str()));
    assert_ne!(header_of(&again, header::CONTENT_LENGTH), Some("0"));

    let authorized = client.get(&url).bearer_auth("token").send().await.unwrap();
    assert_eq!(
        header_of(&authorized, header::CACHE_CONTROL),
        Some("private, no-cache")
    );
    assert!(
        authorized
            .headers()
            .get_all(header::VARY)
            .iter()
            .any(|v| v == "authorization")
    );
}

#[tokio::test]
async fn appview_validators_pass_through_the_proxy() {
    let appview = MockServer::start().await;
    let appview_did = format!("did:web:{}", appview.uri().strip_prefix("http://").unwrap());
    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": appview_did,
            "service": [{
                "id": "#bsky_appview",
                "type": "BskyAppView",
                "serviceEndpoint": appview.uri(),
            }]
        })))
        .mount(&appview)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .and(wiremock::matchers::header("if-none-match", "\"v1\""))
        .respond_with(ResponseTemplate::new(304).insert_header("etag", "\"v1\""))
        .with_priority(1)
        .mount(&appview)
        .await;
    Mock::given(method("GET"))
        .and(path("/xrpc/app.bsky.actor.getProfile"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", "\"v1\"")
                .insert_header("cache-control", "public, max-age=600")
                .set_body_json(json!({ "handle": "alice.test" })),
        )
        .mount(&appview)
        .await;

    let url = format!(
        "{}/xrpc/app.bsky.actor.getProfile?actor=alice.test",
        base_url().await
    );
    let proxy = format!("{appview_did}#bsky_appview");
    let fresh = client()
        .get(&url)
        .header("atproto-proxy", &proxy)
        .send()
        .await
        .unwrap();
    assert_eq!(fresh.status(), StatusCode::OK);
    assert_eq!(header_of(&fresh, header::ETAG), Some("\"v1\""));
    let mut vary = fresh.headers().get_all(header::VARY).iter();
    assert!(vary.any(|v| v == "atproto-proxy"));
    assert_eq!(
        header_of(&fresh, header::CACHE_CONTROL),
        Some("public, no-cache")
    );

    let cached = client()
        .get(&url)
        .header("atproto-proxy", &proxy)
        .header(header::IF_NONE_MATCH, "\"v1\"")
        .send()
        .await
        .unwrap();
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(header_of(&cached, header::ETAG), Some("\"v1\""));
}

#[tokio::test]
async fn content_validators_never_outlive_the_content() {
    let client = client();
    let base = base_url().await;
    let (jwt, did) = create_account_and_login(&client).await;
    let conditional =
        |url: &str, tag: &str| client.get(url).header(header::IF_NONE_MATCH, tag).send();
    let upload: serde_json::Value = client
        .post(format!("{base}/xrpc/com.atproto.repo.uploadBlob"))
        .bearer_auth(&jwt)
        .header(header::CONTENT_TYPE, "image/png")
        .body(vec![0x89, b'P', b'N', b'G', 13, 10, 26, 10])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let blob = upload["blob"].clone();
    let cid = blob["ref"]["$link"].as_str().unwrap().to_string();
    let get_blob = format!("{base}/xrpc/com.atproto.sync.getBlob?did={did}&cid={cid}");
    let get_repo = format!("{base}/xrpc/com.atproto.sync.getRepo?did={did}");

    let unreferenced = conditional(&get_blob, "*").await.unwrap();
    assert_eq!(unreferenced.status(), StatusCode::NOT_FOUND);

    let first = client.get(&get_repo).send().await.unwrap();
    let repo_tag = header_of(&first, header::ETAG).unwrap().to_string();
    assert!(repo_tag.starts_with("W/"));
    let unchanged = conditional(&get_repo, &repo_tag).await.unwrap();
    assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);

    let write = client
        .post(format!("{base}/xrpc/com.atproto.repo.createRecord"))
        .bearer_auth(&jwt)
        .json(&json!({
            "repo": did,
            "collection": "app.bsky.feed.post",
            "record": {
                "text": "hello",
                "createdAt": "2026-01-01T00:00:00Z",
                "embed": { "$type": "app.bsky.embed.images", "images": [{ "alt": "", "image": blob }] }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(write.status(), StatusCode::OK);
    let changed = conditional(&get_repo, &repo_tag).await.unwrap();
    assert_eq!(changed.status(), StatusCode::OK);
    assert_ne!(header_of(&changed, header::ETAG), Some(repo_tag.as_str()));

    let blob_tag = format!("\"{cid}\"");
    let cached = conditional(&get_blob, &blob_tag).await.unwrap();
    assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(header_of(&cached, header::ETAG), Some(blob_tag.as_str()));

    let missing_record = format!(
        "{base}/xrpc/com.atproto.sync.getRecord?did={did}&collection=app.bsky.feed.post&rkey=3zzzzzzzzzzzz"
    );
    let missing = conditional(&missing_record, "*").await.unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);

    set_account_takedown(&did, Some("cache-policy")).await;
    let repo_taken_down = conditional(&get_repo, "*").await.unwrap();
    assert_eq!(repo_taken_down.status(), StatusCode::BAD_REQUEST);
    let blob_taken_down = conditional(&get_blob, &blob_tag).await.unwrap();
    assert_eq!(blob_taken_down.status(), StatusCode::BAD_REQUEST);
}
