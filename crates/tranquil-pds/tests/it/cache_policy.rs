use crate::common::*;
use reqwest::{Response, StatusCode, header};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
