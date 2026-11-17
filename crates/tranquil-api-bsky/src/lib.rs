#[cfg(feature = "bsky")]
pub mod age_assurance;
pub mod preferences;

pub fn xrpc_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::{get, post};

    let router = axum::Router::new()
        .route(
            "/app.bsky.actor.getPreferences",
            get(preferences::get_preferences),
        )
        .route(
            "/app.bsky.actor.putPreferences",
            post(preferences::put_preferences),
        );

    #[cfg(feature = "bsky")]
    let router = router
        .route(
            "/app.bsky.ageassurance.getState",
            get(age_assurance::get_state),
        )
        .route(
            "/app.bsky.unspecced.getAgeAssuranceState",
            get(age_assurance::get_age_assurance_state),
        );

    router
}
