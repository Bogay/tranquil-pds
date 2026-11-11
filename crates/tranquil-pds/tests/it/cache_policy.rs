use crate::common::*;
use reqwest::{Response, StatusCode, header};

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
