pub mod mock_oidc;

use chrono::Utc;
use reqwest::{Client, StatusCode, header};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, OnceLock, RwLock};
#[allow(unused_imports)]
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tranquil_db_traits::CommsMessageType;
use tranquil_pds::cache::{Cache, DistributedRateLimiter};
use tranquil_pds::state::AppState;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

static SERVER_URL: OnceLock<String> = OnceLock::new();
static APP_PORT: OnceLock<u16> = OnceLock::new();
static MOCK_APPVIEW: OnceLock<MockServer> = OnceLock::new();
pub static MOCK_PLC: OnceLock<MockServer> = OnceLock::new();
pub const LEGACY_ROTATION_KEY: [u8; 32] = [0x11; 32];
static MOCK_OIDC: tokio::sync::OnceCell<mock_oidc::MockOidcProvider> =
    tokio::sync::OnceCell::const_new();
static TEST_DB_POOL: OnceLock<sqlx::PgPool> = OnceLock::new();
static TEST_TEMP_DIR: OnceLock<PathBuf> = OnceLock::new();
static CLUSTER: OnceLock<Vec<ServerInstance>> = OnceLock::new();
static TEST_REPOS: OnceLock<Arc<tranquil_db::Repositories>> = OnceLock::new();
static TEST_BLOCK_STORE: OnceLock<tranquil_pds::repo::AnyBlockStore> = OnceLock::new();
static TEST_APP_STATE: OnceLock<AppState> = OnceLock::new();

#[allow(dead_code)]
pub fn is_store_backend() -> bool {
    std::env::var("TRANQUIL_TEST_BACKEND")
        .map(|v| v == "store")
        .unwrap_or(false)
}

#[allow(dead_code)]
pub struct ServerConfig {
    pub pool: Option<sqlx::PgPool>,
    pub cache: Option<(Arc<dyn Cache>, Arc<dyn DistributedRateLimiter>)>,
    pub store_path: Option<PathBuf>,
    pub shared_state: Option<AppState>,
}

#[allow(dead_code)]
#[derive(Clone)]
pub struct ServerInstance {
    pub url: String,
    pub port: u16,
    pub cache: Option<Arc<dyn Cache>>,
    pub distributed_rate_limiter: Option<Arc<dyn DistributedRateLimiter>>,
}

#[cfg(all(not(feature = "external-infra"), feature = "s3"))]
use testcontainers::GenericImage;
#[cfg(all(not(feature = "external-infra"), feature = "s3"))]
use testcontainers::core::{ContainerPort, WaitFor};
#[cfg(not(feature = "external-infra"))]
use testcontainers::{ContainerAsync, ImageExt, runners::AsyncRunner};
#[cfg(not(feature = "external-infra"))]
use testcontainers_modules::postgres::Postgres;
#[cfg(not(feature = "external-infra"))]
static DB_CONTAINER: OnceLock<ContainerAsync<Postgres>> = OnceLock::new();
#[cfg(all(not(feature = "external-infra"), feature = "s3"))]
static S3_CONTAINER: OnceLock<ContainerAsync<GenericImage>> = OnceLock::new();

#[allow(dead_code)]
pub const AUTH_TOKEN: &str = "test-token";
#[allow(dead_code)]
pub const BAD_AUTH_TOKEN: &str = "bad-token";
#[allow(dead_code)]
pub const AUTH_DID: &str = "did:plc:fake";
#[allow(dead_code)]
pub const TARGET_DID: &str = "did:plc:target";

fn has_external_infra() -> bool {
    std::env::var("TRANQUIL_PDS_TEST_INFRA_READY").is_ok()
        || (std::env::var("DATABASE_URL").is_ok()
            && (std::env::var("S3_ENDPOINT").is_ok() || std::env::var("BLOB_STORAGE_PATH").is_ok()))
}

#[cfg(not(feature = "external-infra"))]
fn started_container_ids() -> Vec<String> {
    let db = DB_CONTAINER.get().map(|c| c.id().to_string());
    #[cfg(feature = "s3")]
    let s3 = S3_CONTAINER.get().map(|c| c.id().to_string());
    #[cfg(not(feature = "s3"))]
    let s3: Option<String> = None;
    db.into_iter().chain(s3).collect()
}

#[cfg(feature = "external-infra")]
fn started_container_ids() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
#[ctor::dtor]
fn cleanup() {
    if let Some(temp_dir) = TEST_TEMP_DIR.get() {
        let _ = std::fs::remove_dir_all(temp_dir);
    }
    let ids = started_container_ids();
    if ids.is_empty() {
        return;
    }
    if std::env::var("XDG_RUNTIME_DIR").is_ok() {
        let _ = std::process::Command::new("podman")
            .args(["rm", "-f"])
            .args(&ids)
            .output();
    }
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f"])
        .args(&ids)
        .output();
}

// The authorization pages tie a sign-in to the browser that performed it. Every client a test
// builds stands for the same browser unless it asks to be a different one.
static BROWSER_COOKIE: LazyLock<String> = LazyLock::new(new_browser_cookie);

fn new_browser_cookie() -> String {
    format!("oauth_browser={}", uuid::Uuid::new_v4().simple())
}

fn cookie_headers(cookie: &str) -> reqwest::header::HeaderMap {
    [(
        reqwest::header::COOKIE,
        reqwest::header::HeaderValue::from_str(cookie)
            .expect("A browser cookie is a valid header value"),
    )]
    .into_iter()
    .collect()
}

#[allow(dead_code)]
pub fn browser_cookie() -> &'static str {
    BROWSER_COOKIE.as_str()
}

#[allow(dead_code)]
pub fn browser_headers() -> reqwest::header::HeaderMap {
    cookie_headers(browser_cookie())
}

// A browser only sends that cookie to the authorization pages, so tests of anything that
// looks at cookies elsewhere shouldn't carry it.
#[allow(dead_code)]
pub fn cookieless_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .expect("Failed to build HTTP client")
}

#[allow(dead_code)]
pub fn other_browser_client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(120))
        .default_headers(cookie_headers(&new_browser_cookie()))
        .build()
        .expect("Failed to build HTTP client")
}

#[allow(dead_code)]
pub fn client() -> Client {
    Client::builder()
        .timeout(Duration::from_secs(120))
        .default_headers(browser_headers())
        .build()
        .expect("Failed to build HTTP client")
}

#[allow(dead_code)]
pub fn app_port() -> u16 {
    *APP_PORT.get().expect("APP_PORT not initialized")
}

#[allow(dead_code)]
pub fn pds_hostname() -> String {
    std::env::var("PDS_HOSTNAME").unwrap_or_else(|_| format!("pds.test:{}", app_port()))
}

#[allow(dead_code)]
pub fn pds_endpoint() -> String {
    format!("https://{}", pds_hostname())
}

#[allow(dead_code)]
pub fn store_data_dir() -> Option<PathBuf> {
    std::env::var("TRANQUIL_STORE_DATA_DIR")
        .ok()
        .map(PathBuf::from)
}

pub async fn base_url() -> &'static str {
    SERVER_URL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
                )
                .try_init();
            unsafe {
                std::env::set_var("TRANQUIL_PDS_ALLOW_INSECURE_SECRETS", "1");
            }
            if std::env::var("DOCKER_HOST").is_err()
                && let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
            {
                let podman_sock = std::path::Path::new(&runtime_dir).join("podman/podman.sock");
                if podman_sock.exists() {
                    unsafe {
                        std::env::set_var(
                            "DOCKER_HOST",
                            format!("unix://{}", podman_sock.display()),
                        );
                    }
                }
            }
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                if is_store_backend() {
                    let url = setup_store_backend().await;
                    tx.send(url).unwrap();
                } else if has_external_infra() {
                    let url = setup_with_external_infra().await;
                    tx.send(url).unwrap();
                } else {
                    let url = setup_with_testcontainers().await;
                    tx.send(url).unwrap();
                }
                std::future::pending::<()>().await;
            });
        });
        rx.recv().expect("Failed to start test server")
    })
}

async fn setup_with_external_infra() -> String {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set when using external infra");
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        configure_external_storage_env();
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
        std::env::set_var("PLC_LEGACY_ROTATION_KEY", hex::encode(LEGACY_ROTATION_KEY));
    }
    register_mock_appview().await;
    spawn_app(database_url).await
}

#[cfg(all(not(feature = "external-infra"), not(feature = "s3")))]
async fn setup_with_testcontainers() -> String {
    let temp_dir = std::env::temp_dir().join(format!("tranquil-pds-test-{}", uuid::Uuid::new_v4()));
    let blob_path = temp_dir.join("blobs");
    std::fs::create_dir_all(&blob_path).expect("Failed to create blob temp directory");
    TEST_TEMP_DIR.set(temp_dir).ok();
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        std::env::set_var("BLOB_STORAGE_BACKEND", "filesystem");
        std::env::set_var("BLOB_STORAGE_PATH", blob_path.to_str().unwrap());
        std::env::set_var("MAX_IMPORT_SIZE", "100000000");
        std::env::set_var("SKIP_IMPORT_VERIFICATION", "true");
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
        std::env::set_var("PLC_LEGACY_ROTATION_KEY", hex::encode(LEGACY_ROTATION_KEY));
    }
    register_mock_appview().await;
    let container = Postgres::default()
        .with_tag("18-alpine")
        .with_label("tranquil_pds_test", "true")
        .start()
        .await
        .expect("Failed to start Postgres");
    let connection_string = format!(
        "postgres://postgres:postgres@127.0.0.1:{}",
        container
            .get_host_port_ipv4(5432)
            .await
            .expect("Failed to get port")
    );
    DB_CONTAINER.set(container).ok();
    spawn_app(connection_string).await
}

#[cfg(all(not(feature = "external-infra"), feature = "s3"))]
async fn setup_with_testcontainers() -> String {
    let s3_container = GenericImage::new("cgr.dev/chainguard/minio", "latest")
        .with_wait_for(WaitFor::message_on_stderr("API: http"))
        .with_exposed_port(ContainerPort::Tcp(9000))
        .with_env_var("MINIO_ROOT_USER", "minioadmin")
        .with_env_var("MINIO_ROOT_PASSWORD", "minioadmin")
        .with_cmd(vec!["server".to_string(), "/data".to_string()])
        .with_label("tranquil_pds_test", "true")
        .start()
        .await
        .expect("Failed to start MinIO");
    let s3_port = s3_container
        .get_host_port_ipv4(9000)
        .await
        .expect("Failed to get S3 port");
    let s3_endpoint = format!("http://127.0.0.1:{}", s3_port);
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        std::env::set_var("BLOB_STORAGE_BACKEND", "s3");
        std::env::set_var("S3_BUCKET", "test-bucket");
        std::env::set_var("AWS_ACCESS_KEY_ID", "minioadmin");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "minioadmin");
        std::env::set_var("AWS_REGION", "us-east-1");
        std::env::set_var("S3_ENDPOINT", &s3_endpoint);
        std::env::set_var("MAX_IMPORT_SIZE", "100000000");
        std::env::set_var("SKIP_IMPORT_VERIFICATION", "true");
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
    }
    let s3_client = s3::Client::builder(&s3_endpoint)
        .unwrap()
        .region("us-east-1")
        .addressing_style(s3::AddressingStyle::Path)
        .auth(s3::Auth::from_env().unwrap())
        .build()
        .unwrap();
    s3_client
        .buckets()
        .create("test-bucket")
        .send()
        .await
        .unwrap();
    s3_client
        .buckets()
        .create("test-backups")
        .send()
        .await
        .unwrap();
    register_mock_appview().await;
    S3_CONTAINER.set(s3_container).ok();
    let container = Postgres::default()
        .with_tag("18-alpine")
        .with_label("tranquil_pds_test", "true")
        .start()
        .await
        .expect("Failed to start Postgres");
    let connection_string = format!(
        "postgres://postgres:postgres@127.0.0.1:{}",
        container
            .get_host_port_ipv4(5432)
            .await
            .expect("Failed to get port")
    );
    DB_CONTAINER.set(container).ok();
    spawn_app(connection_string).await
}

#[cfg(feature = "external-infra")]
async fn setup_with_testcontainers() -> String {
    panic!(
        "Testcontainers disabled with external-infra feature. Set DATABASE_URL and BLOB_STORAGE_PATH (or S3_ENDPOINT)."
    );
}

async fn setup_mock_did_document(mock_server: &MockServer, did: &str, service_endpoint: &str) {
    Mock::given(method("GET"))
        .and(path("/.well-known/did.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": did,
            "service": [{
                "id": "#atproto_appview",
                "type": "AtprotoAppView",
                "serviceEndpoint": service_endpoint
            }]
        })))
        .mount(mock_server)
        .await;
}

async fn setup_mock_appview(_mock_server: &MockServer) {}

async fn register_mock_appview() {
    let mock_server = MockServer::start().await;
    setup_mock_appview(&mock_server).await;
    let mock_uri = mock_server.uri();
    let mock_host = mock_uri.strip_prefix("http://").unwrap_or(&mock_uri);
    let mock_did = format!("did:web:{}", mock_host.replace(':', "%3A"));
    setup_mock_did_document(&mock_server, &mock_did, &mock_uri).await;
    MOCK_APPVIEW.set(mock_server).ok();
}

unsafe fn configure_external_storage_env() {
    unsafe {
        if std::env::var("S3_ENDPOINT").is_ok() {
            let s3_endpoint = std::env::var("S3_ENDPOINT").unwrap();
            std::env::set_var("BLOB_STORAGE_BACKEND", "s3");
            std::env::set_var(
                "S3_BUCKET",
                std::env::var("S3_BUCKET").unwrap_or_else(|_| "test-bucket".to_string()),
            );
            std::env::set_var(
                "AWS_ACCESS_KEY_ID",
                std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_else(|_| "minioadmin".to_string()),
            );
            std::env::set_var(
                "AWS_SECRET_ACCESS_KEY",
                std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_else(|_| "minioadmin".to_string()),
            );
            std::env::set_var(
                "AWS_REGION",
                std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".to_string()),
            );
            std::env::set_var("S3_ENDPOINT", &s3_endpoint);
        } else {
            let process_dir =
                std::env::temp_dir().join(format!("tranquil-pds-test-{}", std::process::id()));
            let blob_path = process_dir.join("blobs");
            std::fs::create_dir_all(&blob_path).expect("Failed to create blob directory");
            TEST_TEMP_DIR.set(process_dir).ok();
            std::env::set_var("BLOB_STORAGE_BACKEND", "filesystem");
            std::env::set_var("BLOB_STORAGE_PATH", blob_path.to_str().unwrap());
        }
        std::env::set_var("MAX_IMPORT_SIZE", "100000000");
        std::env::set_var("SKIP_IMPORT_VERIFICATION", "true");
    }
}

type PlcOperationStore = Arc<RwLock<HashMap<String, Value>>>;

struct PlcPostResponder {
    store: PlcOperationStore,
}

impl Respond for PlcPostResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let path = request.url.path();
        let did = urlencoding::decode(path.trim_start_matches('/'))
            .unwrap_or_default()
            .to_string();

        if let Ok(body) = serde_json::from_slice::<Value>(request.body.as_slice())
            && let Ok(mut store) = self.store.write()
        {
            store.insert(did, body);
        }
        ResponseTemplate::new(200)
    }
}

struct PlcGetResponder {
    store: PlcOperationStore,
}

impl Respond for PlcGetResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let path = request.url.path();
        let path_clean = path.trim_start_matches('/');

        let (did, endpoint) = path_clean
            .find("/log/")
            .or_else(|| path_clean.find("/data"))
            .map(|idx| {
                let did = urlencoding::decode(&path_clean[..idx])
                    .unwrap_or_default()
                    .to_string();
                let endpoint = &path_clean[idx..];
                (did, endpoint)
            })
            .unwrap_or_else(|| {
                (
                    urlencoding::decode(path_clean)
                        .unwrap_or_default()
                        .to_string(),
                    "",
                )
            });

        let store = self.store.read().unwrap();
        let operation = store.get(&did);

        match endpoint {
            "/log/last" => {
                let response = operation.cloned().unwrap_or_else(|| {
                    json!({
                        "type": "plc_operation",
                        "rotationKeys": [],
                        "verificationMethods": {},
                        "alsoKnownAs": [],
                        "services": {},
                        "prev": null
                    })
                });
                ResponseTemplate::new(200).set_body_json(response)
            }
            "/log/audit" => ResponseTemplate::new(200).set_body_json(json!([])),
            "/data" => {
                let response = operation
                    .map(|op| {
                        json!({
                            "rotationKeys": op.get("rotationKeys").cloned().unwrap_or(json!([])),
                            "verificationMethods": op.get("verificationMethods").cloned().unwrap_or(json!({})),
                            "alsoKnownAs": op.get("alsoKnownAs").cloned().unwrap_or(json!([])),
                            "services": op.get("services").cloned().unwrap_or(json!({}))
                        })
                    })
                    .unwrap_or_else(|| {
                        json!({
                            "rotationKeys": [],
                            "verificationMethods": {},
                            "alsoKnownAs": [],
                            "services": {}
                        })
                    });
                ResponseTemplate::new(200).set_body_json(response)
            }
            _ => {
                let did_doc = operation
                    .map(|op| operation_to_did_document(&did, op))
                    .unwrap_or_else(|| {
                        json!({
                            "@context": ["https://www.w3.org/ns/did/v1"],
                            "id": did,
                            "alsoKnownAs": [],
                            "verificationMethod": [],
                            "service": []
                        })
                    });
                ResponseTemplate::new(200).set_body_json(did_doc)
            }
        }
    }
}

fn operation_to_did_document(did: &str, op: &Value) -> Value {
    let also_known_as = op
        .get("alsoKnownAs")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let verification_methods: Vec<Value> = op
        .get("verificationMethods")
        .and_then(|v| v.as_object())
        .map(|methods| {
            methods
                .iter()
                .map(|(key, value)| {
                    let did_key = value.as_str().unwrap_or("");
                    let multikey = did_key_to_multikey(did_key);
                    json!({
                        "id": format!("{}#{}", did, key),
                        "type": "Multikey",
                        "controller": did,
                        "publicKeyMultibase": multikey
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let services: Vec<Value> = op
        .get("services")
        .and_then(|v| v.as_object())
        .map(|svcs| {
            svcs.iter()
                .map(|(key, value)| {
                    json!({
                        "id": format!("#{}", key),
                        "type": value.get("type").and_then(|t| t.as_str()).unwrap_or(""),
                        "serviceEndpoint": value.get("endpoint").and_then(|e| e.as_str()).unwrap_or("")
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/multikey/v1"
        ],
        "id": did,
        "alsoKnownAs": also_known_as,
        "verificationMethod": verification_methods,
        "service": services
    })
}

fn did_key_to_multikey(did_key: &str) -> String {
    if !did_key.starts_with("did:key:z") {
        return String::new();
    }
    did_key[8..].to_string()
}

async fn setup_mock_plc_directory() -> String {
    let mock_plc = MockServer::start().await;
    let store: PlcOperationStore = Arc::new(RwLock::new(HashMap::new()));

    Mock::given(method("POST"))
        .respond_with(PlcPostResponder {
            store: store.clone(),
        })
        .mount(&mock_plc)
        .await;

    Mock::given(method("GET"))
        .respond_with(PlcGetResponder {
            store: store.clone(),
        })
        .mount(&mock_plc)
        .await;

    let plc_url = mock_plc.uri();
    MOCK_PLC.set(mock_plc).ok();
    plc_url
}

pub async fn setup_mock_oidc() -> &'static mock_oidc::MockOidcProvider {
    MOCK_OIDC
        .get_or_init(|| async {
            let provider = mock_oidc::MockOidcProvider::start().await;
            unsafe {
                std::env::set_var("SSO_OIDC_ENABLED", "true");
                std::env::set_var("SSO_OIDC_CLIENT_ID", &provider.client_id);
                std::env::set_var("SSO_OIDC_CLIENT_SECRET", &provider.client_secret);
                std::env::set_var("SSO_OIDC_ISSUER", provider.issuer());
                std::env::set_var("SSO_OIDC_DISPLAY_NAME", "MockOIDC");
            }
            provider
        })
        .await
}

async fn spawn_server(config: ServerConfig) -> ServerInstance {
    use tranquil_pds::rate_limit::RateLimiters;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    unsafe {
        std::env::set_var("PDS_HOSTNAME", format!("pds.test:{}", addr.port()));
    }
    tranquil_config::ensure_test_defaults();
    let _ = tranquil_pds::comms::init_templates(&tranquil_config::CommsConfig {
        templates_dir: None,
        template_locales: Vec::new(),
        fallback_to_builtin: true,
    });
    let rate_limiters = RateLimiters::new()
        .with_login_limit(10000)
        .with_account_creation_limit(10000)
        .with_password_reset_limit(10000)
        .with_email_update_limit(10000)
        .with_oauth_authorize_limit(10000)
        .with_oauth_token_limit(10000);
    let cache_refs = config.cache.as_ref().map(|(c, r)| (c.clone(), r.clone()));
    let mut state = match config.shared_state {
        Some(s) => s,
        None => match (config.pool, config.store_path) {
            (Some(pool), _) => tranquil_startup::from_db(pool, CancellationToken::new()).await,
            (None, Some(path)) => {
                tranquil_startup::from_store_at(&path, CancellationToken::new()).await
            }
            (None, None) => tranquil_startup::from_store(CancellationToken::new()).await,
        },
    };
    state = state.with_rate_limiters(rate_limiters);
    TEST_REPOS.set(state.repos.clone()).ok();
    TEST_BLOCK_STORE.set(state.block_store.clone()).ok();
    if let Some((cache, distributed_rate_limiter)) = config.cache {
        state = state.with_cache(cache, distributed_rate_limiter);
    } else {
        tranquil_pds::state::set_rate_limiting_disabled(true);
    }
    TEST_APP_STATE.set(state.clone()).ok();
    tranquil_sync::listener::start_sequencer_listener(state.clone()).await;
    let app = tranquil_pds::app_with_routes(
        state,
        tranquil_pds::ExternalRoutes {
            xrpc: tranquil_api::api_routes().merge(tranquil_sync::sync_routes()),
            oauth: tranquil_oauth_server::oauth_routes(),
            well_known: tranquil_oauth_server::well_known_oauth_routes()
                .merge(tranquil_api::well_known_api_routes()),
            extra: tranquil_api::misc_routes()
                .merge(tranquil_api::webhook_routes())
                .merge(tranquil_oauth_server::frontend_client_metadata_route()),
        },
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let (cache, distributed_rate_limiter) = cache_refs
        .map(|(c, r)| (Some(c), Some(r)))
        .unwrap_or((None, None));
    ServerInstance {
        url: format!("http://localhost:{}", addr.port()),
        port: addr.port(),
        cache,
        distributed_rate_limiter,
    }
}

async fn setup_store_backend() -> String {
    let temp_dir =
        std::env::temp_dir().join(format!("tranquil-pds-store-{}", uuid::Uuid::new_v4()));
    let blob_path = temp_dir.join("blobs");
    let store_path = temp_dir.join("store");
    std::fs::create_dir_all(&blob_path).expect("failed to create blob temp directory");
    std::fs::create_dir_all(&store_path).expect("failed to create store temp directory");
    TEST_TEMP_DIR.set(temp_dir).ok();
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        std::env::set_var("BLOB_STORAGE_BACKEND", "filesystem");
        std::env::set_var("BLOB_STORAGE_PATH", blob_path.to_str().unwrap());
        std::env::set_var("MAX_IMPORT_SIZE", "100000000");
        std::env::set_var("SKIP_IMPORT_VERIFICATION", "true");
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
        std::env::set_var("PLC_LEGACY_ROTATION_KEY", hex::encode(LEGACY_ROTATION_KEY));
        std::env::set_var("REPO_BACKEND", "tranquil-store");
        std::env::set_var("TRANQUIL_STORE_DATA_DIR", store_path.to_str().unwrap());
        std::env::set_var("DATABASE_URL", "postgres://unused/unused");
    }
    register_mock_appview().await;
    let instance = spawn_server(ServerConfig {
        pool: None,
        cache: None,
        store_path: None,
        shared_state: None,
    })
    .await;
    APP_PORT.set(instance.port).ok();
    instance.url
}

async fn spawn_app(database_url: String) -> String {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&database_url)
        .await
        .expect("Failed to connect to Postgres. Make sure the database is running.");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations");
    let test_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&database_url)
        .await
        .expect("Failed to create test pool");
    TEST_DB_POOL.set(test_pool).ok();
    let instance = spawn_server(ServerConfig {
        pool: Some(pool),
        cache: None,
        store_path: None,
        shared_state: None,
    })
    .await;
    APP_PORT.set(instance.port).ok();
    instance.url
}

#[allow(dead_code)]
pub async fn spawn_cluster(pool: Option<sqlx::PgPool>, node_count: usize) -> Vec<ServerInstance> {
    use tranquil_ripple::{RippleConfig, RippleEngine};

    let shutdown = CancellationToken::new();

    let mut ripple_nodes: Vec<(Arc<dyn Cache>, Arc<dyn DistributedRateLimiter>)> =
        Vec::with_capacity(node_count);
    let mut bound_addrs: Vec<SocketAddr> = Vec::with_capacity(node_count);

    for i in 0..node_count {
        let config = RippleConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            seed_peers: bound_addrs.clone(),
            machine_id: i as u64 + 1,
            gossip_interval_ms: 100,
            cache_max_bytes: 64 * 1024 * 1024,
            cluster_key: None,
            allow_insecure: false,
        };
        let (cache, rate_limiter, addr) = RippleEngine::start(config, shutdown.clone())
            .await
            .expect("failed to start ripple node");
        bound_addrs.push(addr);
        ripple_nodes.push((cache, rate_limiter));
    }

    unsafe {
        std::env::set_var("PDS_HOSTNAME", "pds.test");
    }
    tranquil_config::ensure_test_defaults();
    let base_state = match is_store_backend() {
        true => {
            let path = std::env::temp_dir().join(format!(
                "tranquil-pds-cluster-store-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).expect("failed to create cluster store dir");
            Some(tranquil_startup::from_store_at(&path, CancellationToken::new()).await)
        }
        false => None,
    };
    let mut instances: Vec<ServerInstance> = Vec::with_capacity(node_count);
    for (cache, rate_limiter) in ripple_nodes {
        let server_config = ServerConfig {
            pool: pool.clone(),
            cache: Some((cache, rate_limiter)),
            store_path: None,
            shared_state: base_state.clone(),
        };
        let instance = spawn_server(server_config).await;
        instances.push(instance);
    }

    let first = &instances[0];
    APP_PORT.set(first.port).ok();

    let caches: Vec<Arc<dyn Cache>> = instances
        .iter()
        .map(|instance| instance.cache.clone().expect("cluster node has no cache"))
        .collect();
    futures::future::join_all(caches.iter().enumerate().map(|(i, cache)| async move {
        cache
            .set(
                &format!("__cluster_ready_{i}"),
                "1",
                Duration::from_secs(60),
            )
            .await
            .expect("cluster readiness probe failed");
    }))
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let ready = futures::future::join_all(caches.iter().flat_map(|cache| {
            (0..caches.len()).map(move |i| async move {
                cache.get(&format!("__cluster_ready_{i}")).await.is_some()
            })
        }))
        .await
        .into_iter()
        .all(|seen| seen);
        if ready {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cluster nodes did not converge within 10s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    instances
}

#[allow(dead_code)]
pub async fn cluster() -> &'static [ServerInstance] {
    CLUSTER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            unsafe {
                std::env::set_var("TRANQUIL_PDS_ALLOW_INSECURE_SECRETS", "1");
            }
            if std::env::var("DOCKER_HOST").is_err()
                && let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
            {
                let podman_sock = std::path::Path::new(&runtime_dir).join("podman/podman.sock");
                if podman_sock.exists() {
                    unsafe {
                        std::env::set_var(
                            "DOCKER_HOST",
                            format!("unix://{}", podman_sock.display()),
                        );
                    }
                }
            }
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                unsafe {
                    std::env::remove_var("DISABLE_RATE_LIMITING");
                }
                let pool = if is_store_backend() {
                    setup_cluster_store_backend().await
                } else if has_external_infra() {
                    setup_cluster_external_infra().await
                } else {
                    setup_cluster_testcontainers().await
                };
                let nodes = spawn_cluster(pool, 3).await;
                tx.send(nodes).unwrap();
                std::future::pending::<()>().await;
            });
        });
        rx.recv().expect("Failed to start test cluster")
    })
}

async fn setup_cluster_store_backend() -> Option<sqlx::PgPool> {
    let temp_dir = std::env::temp_dir().join(format!(
        "tranquil-pds-cluster-store-{}",
        uuid::Uuid::new_v4()
    ));
    let blob_path = temp_dir.join("blobs");
    let store_path = temp_dir.join("store");
    std::fs::create_dir_all(&blob_path).expect("failed to create blob temp directory");
    std::fs::create_dir_all(&store_path).expect("failed to create store temp directory");
    TEST_TEMP_DIR.set(temp_dir).ok();
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        std::env::set_var("BLOB_STORAGE_BACKEND", "filesystem");
        std::env::set_var("BLOB_STORAGE_PATH", blob_path.to_str().unwrap());
        std::env::set_var("MAX_IMPORT_SIZE", "100000000");
        std::env::set_var("SKIP_IMPORT_VERIFICATION", "true");
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
        std::env::set_var("REPO_BACKEND", "tranquil-store");
        std::env::set_var("TRANQUIL_STORE_DATA_DIR", store_path.to_str().unwrap());
        std::env::set_var("DATABASE_URL", "postgres://unused/unused");
    }
    register_mock_appview().await;
    None
}

async fn setup_cluster_external_infra() -> Option<sqlx::PgPool> {
    let database_url =
        std::env::var("DATABASE_URL").expect("DATABASE_URL must be set when using external infra");
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        configure_external_storage_env();
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
    }
    register_mock_appview().await;
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&database_url)
        .await
        .expect("Failed to connect to Postgres for cluster");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations for cluster");
    let test_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&database_url)
        .await
        .expect("Failed to create test pool for cluster");
    TEST_DB_POOL.set(test_pool).ok();
    Some(pool)
}

#[cfg(not(feature = "external-infra"))]
async fn setup_cluster_testcontainers() -> Option<sqlx::PgPool> {
    let temp_dir =
        std::env::temp_dir().join(format!("tranquil-pds-cluster-{}", uuid::Uuid::new_v4()));
    let blob_path = temp_dir.join("blobs");
    std::fs::create_dir_all(&blob_path).expect("Failed to create blob temp directory");
    TEST_TEMP_DIR.set(temp_dir).ok();
    let _ = setup_mock_oidc().await;
    let plc_url = setup_mock_plc_directory().await;
    unsafe {
        std::env::set_var("BLOB_STORAGE_BACKEND", "filesystem");
        std::env::set_var("BLOB_STORAGE_PATH", blob_path.to_str().unwrap());
        std::env::set_var("MAX_IMPORT_SIZE", "100000000");
        std::env::set_var("SKIP_IMPORT_VERIFICATION", "true");
        std::env::set_var("PLC_DIRECTORY_URL", &plc_url);
    }
    register_mock_appview().await;
    let container = Postgres::default()
        .with_tag("18-alpine")
        .with_label("tranquil_pds_test", "true")
        .start()
        .await
        .expect("Failed to start Postgres for cluster");
    let connection_string = format!(
        "postgres://postgres:postgres@127.0.0.1:{}",
        container
            .get_host_port_ipv4(5432)
            .await
            .expect("Failed to get port")
    );
    DB_CONTAINER.set(container).ok();
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&connection_string)
        .await
        .expect("Failed to connect to Postgres for cluster");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Failed to run migrations for cluster");
    let test_pool = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .connect(&connection_string)
        .await
        .expect("Failed to create test pool for cluster");
    TEST_DB_POOL.set(test_pool).ok();
    Some(pool)
}

#[cfg(feature = "external-infra")]
async fn setup_cluster_testcontainers() -> Option<sqlx::PgPool> {
    panic!(
        "Testcontainers disabled with external-infra feature. Set DATABASE_URL and BLOB_STORAGE_PATH (or S3_ENDPOINT)."
    );
}

#[allow(dead_code)]
pub async fn get_db_connection_string() -> String {
    base_url().await;
    if has_external_infra() {
        std::env::var("DATABASE_URL").expect("DATABASE_URL not set")
    } else {
        #[cfg(not(feature = "external-infra"))]
        {
            let container = DB_CONTAINER.get().expect("DB container not initialized");
            let port = container
                .get_host_port_ipv4(5432)
                .await
                .expect("Failed to get port");
            format!("postgres://postgres:postgres@127.0.0.1:{}/postgres", port)
        }
        #[cfg(feature = "external-infra")]
        {
            panic!("DATABASE_URL must be set with external-infra feature");
        }
    }
}

#[allow(dead_code)]
pub async fn get_test_db_pool() -> &'static sqlx::PgPool {
    base_url().await;
    TEST_DB_POOL.get().expect("TEST_DB_POOL not initialized")
}

#[allow(dead_code)]
pub async fn get_test_repos() -> &'static Arc<tranquil_db::Repositories> {
    base_url().await;
    TEST_REPOS.get().expect("TEST_REPOS not initialized")
}

#[allow(dead_code)]
pub async fn user_id_of(
    repos: &tranquil_db::Repositories,
    did: &tranquil_types::Did,
) -> uuid::Uuid {
    repos
        .user
        .get_id_by_did(did)
        .await
        .expect("DB error")
        .expect("User not found")
}

#[allow(dead_code)]
pub async fn get_test_block_store() -> &'static tranquil_pds::repo::AnyBlockStore {
    base_url().await;
    TEST_BLOCK_STORE
        .get()
        .expect("TEST_BLOCK_STORE not initialized")
}

#[allow(dead_code)]
pub async fn get_test_app_state() -> &'static AppState {
    base_url().await;
    TEST_APP_STATE
        .get()
        .expect("TEST_APP_STATE not initialized")
}

#[allow(dead_code)]
pub async fn flushed_max_seq(
    repos: &tranquil_db::Repositories,
) -> tranquil_db_traits::SequenceNumber {
    repos
        .repo
        .flush_pending_sequences()
        .await
        .expect("flush_pending_sequences");
    repos.repo.get_max_seq().await.expect("get_max_seq")
}

#[allow(dead_code)]
pub async fn sequenced_event_for_did(
    repos: &tranquil_db::Repositories,
    baseline: tranquil_db_traits::SequenceNumber,
    did: &tranquil_types::Did,
) -> tranquil_db_traits::SequencedEvent {
    repos
        .repo
        .flush_pending_sequences()
        .await
        .expect("flush_pending_sequences");
    repos
        .repo
        .get_events_since_seq(baseline, None)
        .await
        .expect("get_events_since_seq")
        .into_iter()
        .rfind(|event| &event.did == did)
        .unwrap_or_else(|| panic!("event for did {did} not found after flush"))
}

fn extract_verification_code(body_text: &str) -> String {
    let lines: Vec<&str> = body_text.lines().collect();
    lines
        .iter()
        .enumerate()
        .find(|(_, line)| line.contains("verification code is:") || line.contains("code is:"))
        .and_then(|(i, _)| lines.get(i + 1).map(|s| s.trim().to_string()))
        .or_else(|| {
            body_text
                .lines()
                .find(|line| line.trim().starts_with("MX"))
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| body_text.to_string())
}

async fn latest_comms_body(did: &str, kind: CommsMessageType) -> String {
    let repos = get_test_repos().await;
    let user_id = user_id_of(repos, &tranquil_types::Did::new(did.to_string()).unwrap()).await;
    let comms = repos
        .infra
        .get_latest_comms_for_user(user_id, kind, 1)
        .await
        .expect("failed to get comms");
    comms
        .first()
        .map(|c| c.body.clone())
        .expect("no comms row of this type")
}

#[allow(dead_code)]
pub async fn newest_comms_token(did: &str, kind: CommsMessageType) -> String {
    latest_comms_body(did, kind)
        .await
        .lines()
        .find(|line| line.trim().starts_with("MX"))
        .map(|line| line.trim().to_string())
        .expect("no token in comms body")
}

#[allow(dead_code)]
pub async fn verify_new_account(client: &Client, did: &str) -> String {
    let body_text = latest_comms_body(did, CommsMessageType::EmailVerification).await;
    let verification_code = extract_verification_code(&body_text);

    let confirm_payload = json!({
        "did": did,
        "verificationCode": verification_code
    });
    let confirm_res = client
        .post(format!(
            "{}/xrpc/com.atproto.server.confirmSignup",
            base_url().await
        ))
        .json(&confirm_payload)
        .send()
        .await
        .expect("confirmSignup request failed");
    assert_eq!(confirm_res.status(), StatusCode::OK, "confirmSignup failed");
    let confirm_body: Value = confirm_res
        .json()
        .await
        .expect("Invalid JSON from confirmSignup");
    confirm_body["accessJwt"]
        .as_str()
        .expect("No accessJwt in confirmSignup response")
        .to_string()
}

#[allow(dead_code)]
pub async fn upload_test_blob(client: &Client, data: &'static str, mime: &'static str) -> Value {
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.uploadBlob",
            base_url().await
        ))
        .header(header::CONTENT_TYPE, mime)
        .bearer_auth(AUTH_TOKEN)
        .body(data)
        .send()
        .await
        .expect("Failed to send uploadBlob request");
    assert_eq!(res.status(), StatusCode::OK, "Failed to upload blob");
    let body: Value = res.json().await.expect("Blob upload response was not JSON");
    body["blob"].clone()
}

#[allow(dead_code)]
pub async fn reference_blob(client: &Client, did: &str, jwt: &str, blob: &Value) {
    let collection = "com.example.blob.ref";
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(jwt)
        .json(&json!({
            "repo": did,
            "collection": collection,
            "record": { "$type": collection, "blob": blob }
        }))
        .send()
        .await
        .expect("Failed to send createRecord");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "Failed to create a record referencing the blob"
    );
}

#[allow(dead_code)]
pub async fn create_test_post(
    client: &Client,
    text: &str,
    reply_to: Option<Value>,
) -> (String, String, String) {
    let collection = "app.bsky.feed.post";
    let mut record = json!({
        "$type": collection,
        "text": text,
        "createdAt": Utc::now().to_rfc3339()
    });
    if let Some(reply_obj) = reply_to {
        record["reply"] = reply_obj;
    }
    let payload = json!({
        "repo": AUTH_DID,
        "collection": collection,
        "record": record
    });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(AUTH_TOKEN)
        .json(&payload)
        .send()
        .await
        .expect("Failed to send createRecord");
    assert_eq!(res.status(), StatusCode::OK, "Failed to create post record");
    let body: Value = res
        .json()
        .await
        .expect("createRecord response was not JSON");
    let uri = body["uri"]
        .as_str()
        .expect("Response had no URI")
        .to_string();
    let cid = body["cid"]
        .as_str()
        .expect("Response had no CID")
        .to_string();
    let rkey = uri
        .split('/')
        .next_back()
        .expect("URI was malformed")
        .to_string();
    (uri, cid, rkey)
}

#[allow(dead_code)]
pub async fn create_account_and_login(client: &Client) -> (String, String) {
    create_account_and_login_internal(client, false).await
}

#[allow(dead_code)]
pub async fn create_admin_account_and_login(client: &Client) -> (String, String) {
    create_account_and_login_internal(client, true).await
}

#[allow(dead_code)]
pub async fn get_email_update_token(did: &str) -> String {
    let repos = get_test_repos().await;
    let parsed_did = tranquil_types::Did::new(did.to_string()).unwrap();
    let user = repos
        .user
        .get_by_did(&parsed_did)
        .await
        .expect("failed to look up user")
        .expect("user not found");
    let comms = repos
        .infra
        .get_latest_comms_for_user(
            user.id,
            tranquil_db_traits::CommsMessageType::EmailUpdate,
            1,
        )
        .await
        .expect("failed to get comms");
    let body_text = comms.first().expect("Verification not found").body.clone();

    body_text
        .lines()
        .skip_while(|line| !line.contains("verification code"))
        .nth(1)
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty())
        .unwrap_or_else(|| {
            body_text
                .lines()
                .find(|line| {
                    let trimmed = line.trim();
                    trimmed.len() == 11 && trimmed.chars().nth(5) == Some('-')
                })
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        })
}

#[allow(dead_code)]
pub async fn get_session(jwt: &str) -> Value {
    client()
        .get(format!(
            "{}/xrpc/com.atproto.server.getSession",
            base_url().await
        ))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[allow(dead_code)]
pub async fn set_email_auth_factor(jwt: &str, enabled: bool) {
    let session = get_session(jwt).await;
    let res = client()
        .post(format!(
            "{}/xrpc/com.atproto.server.requestEmailUpdate",
            base_url().await
        ))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let token = get_email_update_token(session["did"].as_str().unwrap()).await;
    let res = client()
        .post(format!(
            "{}/xrpc/com.atproto.server.updateEmail",
            base_url().await
        ))
        .bearer_auth(jwt)
        .json(&json!({
            "email": session["email"],
            "emailAuthFactor": enabled,
            "token": token
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}

#[allow(dead_code)]
pub struct Totp {
    secret: Vec<u8>,
    pub backup_codes: Vec<String>,
}

#[allow(dead_code)]
impl Totp {
    pub fn code(&self) -> String {
        totp_rs::TOTP::new(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            self.secret.clone(),
            None,
            String::new(),
        )
        .unwrap()
        .generate_current()
        .unwrap()
    }
}

#[allow(dead_code)]
pub async fn enable_totp(jwt: &str) -> Totp {
    let res = client()
        .post(format!(
            "{}/xrpc/com.atproto.server.createTotpSecret",
            base_url().await
        ))
        .bearer_auth(jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let created: Value = res.json().await.unwrap();
    let secret = base32::decode(
        base32::Alphabet::Rfc4648 { padding: false },
        created["secret"].as_str().unwrap(),
    )
    .unwrap();
    let pending = Totp {
        secret,
        backup_codes: Vec::new(),
    };
    let res = client()
        .post(format!(
            "{}/xrpc/com.atproto.server.enableTotp",
            base_url().await
        ))
        .bearer_auth(jwt)
        .json(&json!({ "code": pending.code() }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let enabled: Value = res.json().await.unwrap();
    Totp {
        backup_codes: serde_json::from_value(enabled["backupCodes"].clone()).unwrap(),
        ..pending
    }
}

async fn create_account_and_login_internal(client: &Client, make_admin: bool) -> (String, String) {
    let mut last_error = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(100 * (attempt as u64 + 1))).await;
        }
        let handle = format!("u{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let payload = json!({
            "handle": handle,
            "email": format!("{}@example.com", handle),
            "password": "Testpass123!"
        });
        let res = match client
            .post(format!(
                "{}/xrpc/com.atproto.server.createAccount",
                base_url().await
            ))
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_error = format!("Request failed: {}", e);
                continue;
            }
        };
        if res.status() == StatusCode::OK {
            let body: Value = res.json().await.expect("Invalid JSON");
            let did = body["did"].as_str().expect("No did").to_string();
            if make_admin {
                let repos = get_test_repos().await;
                repos
                    .user
                    .set_admin_status(&tranquil_types::Did::new(did.clone()).unwrap(), true)
                    .await
                    .expect("Failed to mark user as admin");
            }
            let verification_required = body["verificationRequired"].as_bool().unwrap_or(true);
            if let Some(access_jwt) = body["accessJwt"].as_str()
                && !verification_required
            {
                return (access_jwt.to_string(), did);
            }
            let body_text = latest_comms_body(&did, CommsMessageType::EmailVerification).await;
            let verification_code = extract_verification_code(&body_text);

            let confirm_payload = json!({
                "did": did,
                "verificationCode": verification_code
            });
            let confirm_res = client
                .post(format!(
                    "{}/xrpc/com.atproto.server.confirmSignup",
                    base_url().await
                ))
                .json(&confirm_payload)
                .send()
                .await
                .expect("confirmSignup request failed");
            if confirm_res.status() == StatusCode::OK {
                let confirm_body: Value = confirm_res
                    .json()
                    .await
                    .expect("Invalid JSON from confirmSignup");
                let access_jwt = confirm_body["accessJwt"]
                    .as_str()
                    .expect("No accessJwt in confirmSignup response")
                    .to_string();
                return (access_jwt, did);
            }
            last_error = format!("confirmSignup failed: {:?}", confirm_res.text().await);
            continue;
        }
        last_error = format!("Status {}: {:?}", res.status(), res.text().await);
    }
    panic!("Failed to create account after 3 attempts: {}", last_error);
}
