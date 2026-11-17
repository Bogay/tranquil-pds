pub mod caddy;
pub mod logo;
pub mod meta;

use tranquil_pds::state::AppState;

pub fn xrpc_routes() -> axum::Router<AppState> {
    use axum::routing::get;

    axum::Router::new().route("/_health", get(meta::health))
}

pub fn well_known_routes() -> axum::Router<AppState> {
    use axum::routing::get;

    let routes = axum::Router::new();

    if tranquil_config::get().server.enable_caddy_on_demand_tls {
        routes.route("/caddy/ask", get(caddy::caddy_ask))
    } else {
        routes
    }
}

pub fn extra_routes() -> axum::Router<AppState> {
    use axum::routing::get;

    let router = axum::Router::new()
        .route("/health", get(meta::health))
        .route("/robots.txt", get(meta::robots_txt))
        .route("/favicon.ico", get(logo::get_logo));

    if tranquil_config::get().server.rfc_moo_compliance {
        router.route("/cow.txt", get(meta::cow_txt))
    } else {
        router
    }
}
