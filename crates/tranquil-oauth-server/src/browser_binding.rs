use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, header::SET_COOKIE},
    middleware::Next,
    response::Response,
};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tranquil_pds::state::AppState;
use tranquil_types::RequestId;

const BROWSER_COOKIE_NAME: &str = "oauth_browser";
const BROWSER_COOKIE_MAX_AGE_SECONDS: u64 = 365 * 24 * 60 * 60;
const BINDING_TTL: Duration = Duration::from_secs(2 * 60 * 60);

const NON_BROWSER_PATHS: [&str; 5] = ["/par", "/token", "/revoke", "/introspect", "/jwks"];

tokio::task_local! {
    static BROWSER: String;
}

fn extract_browser_cookie(headers: &HeaderMap) -> Option<String> {
    let prefix = format!("{BROWSER_COOKIE_NAME}=");
    headers
        .get_all("cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .find_map(|cookie| cookie.trim().strip_prefix(prefix.as_str()))
        .filter(|value| value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_owned)
}

fn make_browser_cookie(browser: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{}={}; Path=/oauth; HttpOnly; Secure; SameSite=Lax; Max-Age={}",
        BROWSER_COOKIE_NAME, browser, BROWSER_COOKIE_MAX_AGE_SECONDS
    ))
    .ok()
}

// Gives every browser that talks to the authorization pages an opaque identifier, and makes
// it available to the handlers below without threading headers through them. A browser
// without one gets it on this response, and is already known by it while the request runs.
pub async fn browser_cookie_middleware(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if NON_BROWSER_PATHS.iter().any(|p| path.ends_with(p)) {
        return next.run(request).await;
    }
    let presented = extract_browser_cookie(request.headers());
    let is_new = presented.is_none();
    let browser = presented.unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string());
    let mut response = BROWSER.scope(browser.clone(), next.run(request)).await;
    if is_new && let Some(cookie) = make_browser_cookie(&browser) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

fn current_browser() -> Option<String> {
    BROWSER.try_with(Clone::clone).ok()
}

fn binding_key(request_id: &RequestId) -> String {
    format!("oauth_request_browser:{}", request_id.as_str())
}

// Call this before moving a request to an authenticated stage, so the binding is already in
// place by the time the request becomes usable for consent.
pub(crate) async fn bind_request_to_browser(state: &AppState, request_id: &RequestId) {
    let Some(browser) = current_browser() else {
        return;
    };
    if let Err(e) = state
        .cache
        .set(&binding_key(request_id), &browser, BINDING_TTL)
        .await
    {
        tracing::warn!(error = ?e, "Failed to bind authorization request to browser");
    }
}

// SPECAMB: the spec doesn't say how an authorization server ties a request to the user agent
// that authenticated. The reference implementation binds the request to a device cookie and
// refuses to authorize it from any other device (oauth-provider's RequestManager), so once a
// request is authenticated only the browser that did so may consent to, deny or renew it.
// A request with no binding at all is refused too.
pub(crate) async fn is_bound_to_this_browser(state: &AppState, request_id: &RequestId) -> bool {
    let Some(bound) = state.cache.get(&binding_key(request_id)).await else {
        return false;
    };
    current_browser().is_some_and(|browser| bool::from(browser.as_bytes().ct_eq(bound.as_bytes())))
}
