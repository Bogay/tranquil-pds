pub mod discord;
pub mod telegram;

pub fn extra_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::post;

    axum::Router::new()
        .route(
            "/webhook/telegram",
            post(telegram::handle_telegram_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/webhook/discord",
            post(discord::handle_discord_webhook)
                .layer(axum::extract::DefaultBodyLimit::max(64 * 1024)),
        )
}
