pub mod did;
pub mod plc;

pub use did::{
    get_recommended_did_credentials, resolve_handle, update_handle, user_did_doc,
    well_known_atproto_did, well_known_did,
};
pub use plc::{request_plc_operation_signature, sign_plc_operation, submit_plc_operation};

pub fn xrpc_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route("/com.atproto.identity.resolveHandle", get(resolve_handle))
        .route(
            "/com.atproto.identity.getRecommendedDidCredentials",
            get(get_recommended_did_credentials),
        )
        .route("/com.atproto.identity.updateHandle", post(update_handle))
        .route(
            "/com.atproto.identity.requestPlcOperationSignature",
            post(request_plc_operation_signature),
        )
        .route(
            "/com.atproto.identity.signPlcOperation",
            post(sign_plc_operation),
        )
        .route(
            "/com.atproto.identity.submitPlcOperation",
            post(submit_plc_operation),
        )
}

pub fn well_known_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::get;

    axum::Router::new()
        .route("/did.json", get(well_known_did))
        .route("/atproto-did", get(well_known_atproto_did))
}

pub fn extra_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::get;

    axum::Router::new().route("/u/{handle}/did.json", get(user_did_doc))
}
