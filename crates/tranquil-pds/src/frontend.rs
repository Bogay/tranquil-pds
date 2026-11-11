use axum::Router;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache_policy::apply;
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
        let app = mount(Router::new(), dir.to_str().unwrap()).layer(middleware::from_fn(apply));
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
}
