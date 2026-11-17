use tranquil_pds::state::AppState;

pub fn api_routes() -> axum::Router<AppState> {
    let router = axum::Router::new()
        .merge(tranquil_api_server::xrpc_routes())
        .merge(tranquil_api_repo::xrpc_routes())
        .merge(tranquil_api_identity::xrpc_routes())
        .merge(tranquil_api_admin::xrpc_routes())
        .merge(tranquil_api_moderation::xrpc_routes())
        .merge(tranquil_api_temp::xrpc_routes())
        .merge(tranquil_api_dashboard::xrpc_routes())
        .merge(tranquil_api_misc::xrpc_routes());

    // BSKY: Bluesky requires PDSs to implement its private preferences API
    #[cfg(feature = "bsky-support")]
    let router = router.merge(tranquil_api_bsky::xrpc_routes());

    router
}

pub fn well_known_api_routes() -> axum::Router<AppState> {
    tranquil_api_identity::well_known_routes().merge(tranquil_api_misc::well_known_routes())
}

pub fn webhook_routes() -> axum::Router<AppState> {
    tranquil_api_webhooks::extra_routes()
}

pub fn misc_routes() -> axum::Router<AppState> {
    tranquil_api_misc::extra_routes().merge(tranquil_api_identity::extra_routes())
}
