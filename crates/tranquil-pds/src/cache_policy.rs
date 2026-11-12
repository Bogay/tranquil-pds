use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;

use axum::{
    body::{Body, HttpBody, to_bytes},
    extract::{FromRequestParts, Request, State},
    middleware::Next,
    response::{IntoResponse, IntoResponseParts, Response, ResponseParts},
};
use cid::Cid;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header, request::Parts};
use sha2::{Digest, Sha256};

const MAX_HASHED_BODY: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Store {
    Public,
    Private,
    Nobody,
}

#[derive(Clone, Default)]
pub struct Policy {
    immutable: Arc<HashSet<String>>,
}

impl Policy {
    pub fn new(immutable: HashSet<String>) -> Self {
        Self {
            immutable: Arc::new(immutable),
        }
    }
}

#[derive(Clone, Copy)]
enum Fresh {
    Revalidate,
    Immutable,
}

#[derive(Clone, Debug)]
pub struct ETag {
    weak: bool,
    opaque: String,
}

impl ETag {
    pub fn strong_from_cid(cid: &Cid) -> Self {
        Self::strong(cid.to_string())
    }

    pub fn weak_from_commit(commit: &Cid) -> Self {
        Self {
            weak: true,
            opaque: commit.to_string(),
        }
    }

    pub fn from_upstream(value: &HeaderValue) -> Option<Self> {
        let parsed = IfNoneMatch::default().parse_line(value.to_str().ok()?);
        match (parsed.any, <[ETag; 1]>::try_from(parsed.tags)) {
            (false, Ok([etag])) => Some(etag),
            _ => None,
        }
    }

    fn strong(opaque: String) -> Self {
        Self {
            weak: false,
            opaque,
        }
    }

    fn header_value(&self) -> HeaderValue {
        let prefix = if self.weak { "W/" } else { "" };
        HeaderValue::from_str(&format!("{prefix}\"{}\"", self.opaque))
            .expect("entity tags are visible ASCII")
    }
}

impl IntoResponseParts for ETag {
    type Error = Infallible;

    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Infallible> {
        res.extensions_mut().insert(self);
        Ok(res)
    }
}

#[derive(Clone, Debug, Default)]
pub struct IfNoneMatch {
    any: bool,
    tags: Vec<ETag>,
    lines: Vec<HeaderValue>,
}

impl IfNoneMatch {
    fn read(headers: &HeaderMap) -> Self {
        let lines: Vec<HeaderValue> = headers
            .get_all(header::IF_NONE_MATCH)
            .iter()
            .cloned()
            .collect();
        let parsed = lines
            .iter()
            .filter_map(|line| line.to_str().ok())
            .fold(Self::default(), Self::parse_line);
        Self { lines, ..parsed }
    }

    fn parse_line(mut self, line: &str) -> Self {
        let mut rest = line;
        loop {
            rest = rest.trim_start_matches([' ', '\t', ',']);
            if let Some(after) = rest.strip_prefix('*') {
                self.any = true;
                rest = after;
                continue;
            }
            let (weak, tagged) = match rest.strip_prefix("W/") {
                Some(after) => (true, after),
                None => (false, rest),
            };
            let Some((opaque, after)) = tagged
                .strip_prefix('"')
                .and_then(|quoted| quoted.split_once('"'))
            else {
                return self;
            };
            self.tags.push(ETag {
                weak,
                opaque: opaque.to_string(),
            });
            rest = after;
        }
    }

    pub fn matches(&self, etag: &ETag) -> bool {
        self.any || self.tags.iter().any(|tag| tag.opaque == etag.opaque)
    }

    pub fn not_modified(&self, etag: ETag) -> Option<Response> {
        self.matches(&etag)
            .then(|| (StatusCode::NOT_MODIFIED, etag, ()).into_response())
    }

    pub fn lines(&self) -> &[HeaderValue] {
        &self.lines
    }
}

impl<S: Send + Sync> FromRequestParts<S> for IfNoneMatch {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(parts.extensions.get::<Self>().cloned().unwrap_or_default())
    }
}

struct CacheContext {
    floor: Store,
    head: bool,
    if_none_match: IfNoneMatch,
    path: String,
}

impl CacheContext {
    fn take(req: &mut Request) -> Self {
        let path = req.uri().path().to_string();
        let floor = match *req.method() {
            Method::GET | Method::HEAD
                if req.headers().contains_key(header::AUTHORIZATION)
                    || req.headers().contains_key(header::COOKIE) =>
            {
                Store::Private
            }
            Method::GET | Method::HEAD => Store::Public,
            _ => Store::Nobody,
        };
        let head = req.method() == Method::HEAD;
        if head {
            *req.method_mut() = Method::GET;
        }
        let headers = req.headers_mut();
        let if_none_match = IfNoneMatch::read(headers);
        if headers.contains_key(header::IF_RANGE) {
            headers.remove(header::RANGE);
        }
        [
            header::IF_NONE_MATCH,
            header::IF_MODIFIED_SINCE,
            header::IF_UNMODIFIED_SINCE,
            header::IF_RANGE,
        ]
        .iter()
        .for_each(|name| {
            headers.remove(name);
        });
        req.extensions_mut().insert(if_none_match.clone());
        Self {
            floor,
            head,
            if_none_match,
            path,
        }
    }
}

enum StatusClass {
    Informational,
    Ok,
    NotModified,
    Other,
}

impl StatusClass {
    fn of(status: StatusCode) -> Self {
        match status {
            StatusCode::OK => Self::Ok,
            StatusCode::NOT_MODIFIED => Self::NotModified,
            s if s.is_informational() => Self::Informational,
            _ => Self::Other,
        }
    }
}

pub async fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

pub async fn apply(State(policy): State<Policy>, mut req: Request, next: Next) -> Response {
    let ctx = CacheContext::take(&mut req);
    let res = finish(next.run(req).await, &ctx, &policy).await;
    if ctx.head && res.status() != StatusCode::NOT_MODIFIED {
        without_body(res)
    } else {
        res
    }
}

fn without_body(mut res: Response) -> Response {
    if let Some(length) = res.body().size_hint().exact() {
        res.headers_mut()
            .entry(header::CONTENT_LENGTH)
            .or_insert_with(|| HeaderValue::from(length));
    }
    *res.body_mut() = Body::empty();
    res
}

async fn finish(mut res: Response, ctx: &CacheContext, policy: &Policy) -> Response {
    use StatusClass::*;
    let level = if res.headers().contains_key(header::SET_COOKIE) {
        ctx.floor.max(Store::Private)
    } else {
        ctx.floor
    };
    let trusted = res.extensions_mut().remove::<ETag>();
    res.headers_mut().remove(header::ETAG);
    res.headers_mut().remove(header::LAST_MODIFIED);
    match (level, StatusClass::of(res.status())) {
        (Store::Public | Store::Private | Store::Nobody, Informational) => res,
        (Store::Nobody, Ok | NotModified | Other) => stamp(res, Store::Nobody, Fresh::Revalidate),
        (Store::Public | Store::Private, Ok | NotModified | Other)
            if res.headers().contains_key(header::CACHE_CONTROL) =>
        {
            res
        }
        (Store::Public | Store::Private, Ok) if policy.immutable.contains(&ctx.path) => {
            stamp(res, level, Fresh::Immutable)
        }
        (Store::Public | Store::Private, Ok) => {
            let (res, etag) = match trusted {
                Some(etag) => (res, Some(etag)),
                None => hash_body(res).await,
            };
            revalidate(
                stamp(res, level, Fresh::Revalidate),
                etag,
                &ctx.if_none_match,
            )
        }
        (Store::Public | Store::Private, NotModified) => {
            not_modified(stamp(res, level, Fresh::Revalidate), trusted)
        }
        (Store::Public | Store::Private, Other) => stamp(res, level, Fresh::Revalidate),
    }
}

fn cache_control(level: Store, fresh: Fresh) -> HeaderValue {
    HeaderValue::from_static(match (level, fresh) {
        (Store::Public, Fresh::Revalidate) => "public, no-cache",
        (Store::Private, Fresh::Revalidate) => "private, no-cache",
        (Store::Public, Fresh::Immutable) => "public, max-age=31536000, immutable",
        (Store::Private, Fresh::Immutable) => "private, max-age=31536000, immutable",
        (Store::Nobody, Fresh::Revalidate | Fresh::Immutable) => "no-store",
    })
}

fn stamp(mut res: Response, level: Store, fresh: Fresh) -> Response {
    let headers = res.headers_mut();
    headers.insert(header::CACHE_CONTROL, cache_control(level, fresh));
    match level {
        Store::Public => {}
        Store::Private => add_vary(headers, header::AUTHORIZATION),
        Store::Nobody => {
            headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
        }
    }
    res
}

fn add_vary(headers: &mut HeaderMap, name: HeaderName) {
    let present = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .any(|field| field == "*" || field.eq_ignore_ascii_case(name.as_str()));
    if !present {
        headers.append(header::VARY, HeaderValue::from_name(name));
    }
}

fn revalidate(mut res: Response, etag: Option<ETag>, if_none_match: &IfNoneMatch) -> Response {
    match etag {
        Some(etag) if if_none_match.matches(&etag) => not_modified(res, Some(etag)),
        Some(etag) => {
            res.headers_mut().insert(header::ETAG, etag.header_value());
            res
        }
        None => res,
    }
}

async fn hash_body(res: Response) -> (Response, Option<ETag>) {
    let declared = res
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse().ok());
    let length = res.body().size_hint().exact().or(declared);
    if !length.is_some_and(|length| length <= MAX_HASHED_BODY as u64) {
        return (res, None);
    }
    let (parts, body) = res.into_parts();
    match to_bytes(body, MAX_HASHED_BODY).await {
        Ok(bytes) => {
            let etag = ETag::strong(hex::encode(Sha256::digest(&bytes)));
            (Response::from_parts(parts, Body::from(bytes)), Some(etag))
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR.into_response(), None),
    }
}

fn not_modified(res: Response, etag: Option<ETag>) -> Response {
    let mut out = StatusCode::NOT_MODIFIED.into_response();
    let headers = out.headers_mut();
    [header::CACHE_CONTROL, header::VARY, header::DATE]
        .into_iter()
        .for_each(|name| {
            res.headers().get_all(&name).iter().for_each(|value| {
                headers.append(name.clone(), value.clone());
            });
        });
    if let Some(etag) = etag {
        headers.insert(header::ETAG, etag.header_value());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, middleware, routing::get};
    use tower::ServiceExt;

    fn app() -> Router {
        let own = || async { [(header::CACHE_CONTROL, "public, max-age=60")] };
        Router::new()
            .route(
                "/page",
                get(|| async { "page" }).post(|| async { "posted" }),
            )
            .route(
                "/login",
                get(|| async { [(header::SET_COOKIE, "session=1")] }),
            )
            .route(
                "/stale",
                get(|| async {
                    [
                        (header::ETAG, "\"mtime\""),
                        (header::LAST_MODIFIED, "Thu, 01 Jan 1970 00:00:01 GMT"),
                    ]
                }),
            )
            .route("/own", get(own).post(own))
            .layer(middleware::from_fn_with_state(Policy::default(), apply))
    }

    async fn send(method: Method, path: &str, headers: &[(HeaderName, &str)]) -> Response {
        let req = headers
            .iter()
            .fold(
                Request::builder().method(method).uri(path),
                |req, (name, value)| req.header(name, *value),
            )
            .body(Body::empty())
            .unwrap();
        app().oneshot(req).await.unwrap()
    }

    fn header_of(res: &Response, name: HeaderName) -> Option<&str> {
        res.headers().get(name).and_then(|v| v.to_str().ok())
    }

    const NONE: &[(HeaderName, &str)] = &[];
    const AUTH: &[(HeaderName, &str)] = &[(header::AUTHORIZATION, "Bearer token")];
    const COOKIE: &[(HeaderName, &str)] = &[(header::COOKIE, "session=1")];
    const VARY_AUTH: Option<&str> = Some("authorization");

    #[tokio::test]
    async fn finish_table() {
        #[rustfmt::skip]
        let cases = [
            (Method::GET,  "/page",       NONE,   200, "public, no-cache",   true,  None),
            (Method::GET,  "/page",       AUTH,   200, "private, no-cache",  true,  VARY_AUTH),
            (Method::GET,  "/page",       COOKIE, 200, "private, no-cache",  true,  VARY_AUTH),
            (Method::POST, "/page",       NONE,   200, "no-store",           false, None),
            (Method::GET,  "/login",      NONE,   200, "private, no-cache",  true,  VARY_AUTH),
            (Method::GET,  "/missing",    NONE,   404, "public, no-cache",   false, None),
            (Method::GET,  "/own",        NONE,   200, "public, max-age=60", false, None),
            (Method::GET,  "/own",        AUTH,   200, "public, max-age=60", false, None),
            (Method::POST, "/own",        NONE,   200, "no-store",           false, None),
        ];
        for (method, path, headers, status, cache_control, etag, vary) in cases {
            let case = format!("{method} {path} {headers:?}");
            let res = send(method, path, headers).await;
            assert_eq!(res.status().as_u16(), status, "{case}");
            assert_eq!(
                header_of(&res, header::CACHE_CONTROL),
                Some(cache_control),
                "{case}"
            );
            assert_eq!(res.headers().contains_key(header::ETAG), etag, "{case}");
            assert_eq!(header_of(&res, header::VARY), vary, "{case}");
            let pragma = (cache_control == "no-store").then_some("no-cache");
            assert_eq!(header_of(&res, header::PRAGMA), pragma, "{case}");
        }
    }

    #[tokio::test]
    async fn inner_validators_are_replaced() {
        let res = send(Method::GET, "/stale", &[]).await;
        assert_ne!(header_of(&res, header::ETAG), Some("\"mtime\""));
        assert!(res.headers().contains_key(header::ETAG));
        assert!(!res.headers().contains_key(header::LAST_MODIFIED));
    }

    #[tokio::test]
    async fn every_if_none_match_line_is_read() {
        let res = send(Method::GET, "/page", &[]).await;
        let etag = header_of(&res, header::ETAG).unwrap().to_string();
        let weak = format!("W/{etag}");
        for lines in [vec!["\"other\"", weak.as_str()], vec!["*"]] {
            let headers: Vec<_> = lines
                .iter()
                .map(|line| (header::IF_NONE_MATCH, *line))
                .collect();
            let res = send(Method::GET, "/page", &headers).await;
            assert_eq!(res.status(), StatusCode::NOT_MODIFIED, "{lines:?}");
            assert_eq!(
                header_of(&res, header::ETAG),
                Some(etag.as_str()),
                "{lines:?}"
            );
            assert_eq!(
                header_of(&res, header::CACHE_CONTROL),
                Some("public, no-cache"),
                "{lines:?}"
            );
            assert!(
                !res.headers().contains_key(header::CONTENT_TYPE),
                "{lines:?}"
            );
        }
    }
}
