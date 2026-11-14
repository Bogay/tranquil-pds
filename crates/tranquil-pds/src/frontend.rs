use std::collections::{HashMap, HashSet};

use axum::Router;
use serde::Deserialize;
use tower_http::services::{ServeDir, ServeFile};

pub fn mount(router: Router, frontend_dir: &str) -> Router {
    let index_path = format!("{}/index.html", frontend_dir);
    let homepage_path = format!("{}/homepage.html", frontend_dir);

    let homepage_exists = std::path::Path::new(&homepage_path).exists();
    let homepage_file = if homepage_exists {
        homepage_path
    } else {
        index_path.clone()
    };

    let spa_router = Router::new().fallback_service(ServeFile::new(&index_path));

    let serve_dir = ServeDir::new(frontend_dir).not_found_service(ServeFile::new(&index_path));

    router
        .route_service("/", ServeFile::new(&homepage_file))
        .nest("/app", spa_router)
        .fallback_service(serve_dir)
}

#[derive(Deserialize)]
struct Chunk {
    file: String,
    #[serde(default)]
    css: Vec<String>,
    #[serde(default)]
    assets: Vec<String>,
}

pub fn hashed_assets(frontend_dir: &str) -> HashSet<String> {
    std::fs::read(format!("{}/.vite/manifest.json", frontend_dir))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<HashMap<String, Chunk>>(&bytes).ok())
        .unwrap_or_default()
        .into_values()
        .flat_map(|chunk| {
            std::iter::once(chunk.file)
                .chain(chunk.css)
                .chain(chunk.assets)
        })
        .filter(|file| has_content_hash(file))
        .map(|file| format!("/{file}"))
        .collect()
}

fn has_content_hash(file: &str) -> bool {
    let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
    stem.len() > 9 && stem.as_bytes()[stem.len() - 9] == b'-'
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_policy::{Policy, apply};
    use axum::{body::Body, extract::Request, middleware, response::Response};
    use http::{HeaderName, Method, StatusCode, header};
    use std::time::{Duration, UNIX_EPOCH};
    use tower::ServiceExt;

    const EPOCH: &str = "Thu, 01 Jan 1970 00:00:01 GMT";

    fn write_like_nix(path: std::path::PathBuf, contents: &str) {
        std::fs::write(&path, contents).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(1))
            .unwrap();
    }

    async fn fetch(
        dir: &std::path::Path,
        method: Method,
        uri: &str,
        headers: &[(HeaderName, &str)],
    ) -> Response {
        let dir = dir.to_str().unwrap();
        let policy = Policy::new(hashed_assets(dir));
        let app = mount(Router::new(), dir).layer(middleware::from_fn_with_state(policy, apply));
        let req = headers
            .iter()
            .fold(
                Request::builder().method(method).uri(uri),
                |req, (name, value)| req.header(name, *value),
            )
            .body(Body::empty())
            .unwrap();
        app.oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn pages_revalidate_by_content_not_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let page = async |method: Method, headers: &[(HeaderName, &str)]| {
            fetch(dir.path(), method, "/app/settings", headers).await
        };
        write_like_nix(dir.path().join("index.html"), "index v1");

        let stale = page(Method::GET, &[(header::IF_MODIFIED_SINCE, EPOCH)]).await;
        assert_eq!(stale.status(), StatusCode::OK);
        assert!(stale.headers().get(header::LAST_MODIFIED).is_none());
        let etag = stale.headers()[header::ETAG].to_str().unwrap().to_string();

        let head = page(Method::HEAD, &[]).await;
        assert_eq!(head.headers()[header::ETAG], etag.as_str());

        let unchanged = page(Method::GET, &[(header::IF_NONE_MATCH, &etag)]).await;
        assert_eq!(unchanged.status(), StatusCode::NOT_MODIFIED);

        write_like_nix(dir.path().join("index.html"), "index v2");
        let changed = page(Method::GET, &[(header::IF_NONE_MATCH, &etag)]).await;
        assert_eq!(changed.status(), StatusCode::OK);
        assert_ne!(changed.headers()[header::ETAG], etag.as_str());
    }

    #[tokio::test]
    async fn only_hashed_build_assets_are_immutable() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".vite")).unwrap();
        std::fs::create_dir_all(dir.path().join("assets")).unwrap();
        std::fs::write(
            dir.path().join(".vite/manifest.json"),
            r#"{"index.html": {"file": "assets/index-B2x_k-9Q.js", "css": ["assets/index.css"]}}"#,
        )
        .unwrap();
        ["index-B2x_k-9Q.js", "index.css", "other-C3y_m-0R.js"]
            .iter()
            .for_each(|name| std::fs::write(dir.path().join("assets").join(name), name).unwrap());

        let cases = [
            (
                "/assets/index-B2x_k-9Q.js",
                "public, max-age=31536000, immutable",
            ),
            ("/assets/index.css", "public, no-cache"),
            ("/assets/other-C3y_m-0R.js", "public, no-cache"),
        ];
        for (uri, cache_control) in cases {
            let res = fetch(dir.path(), Method::GET, uri, &[]).await;
            assert_eq!(res.status(), StatusCode::OK, "{uri}");
            assert_eq!(res.headers()[header::CACHE_CONTROL], cache_control, "{uri}");
        }
    }
}
