pub mod account_status;
pub mod app_password;
pub mod create_account;
pub mod email;
pub mod invite;
pub mod meta;
pub mod passkeys;
pub mod password;
pub mod service_auth;
pub mod session;
pub mod signing_key;
pub mod totp;
pub mod verify_email;

pub fn xrpc_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::{get, post};

    let no_store = axum::middleware::map_response(tranquil_pds::cache_policy::no_store);

    axum::Router::new()
        .route(
            "/com.atproto.server.createAccount",
            post(create_account::create_account),
        )
        .route(
            "/com.atproto.server.describeServer",
            get(meta::describe_server),
        )
        .route(
            "/com.atproto.server.createSession",
            post(session::create_session),
        )
        .route("/com.atproto.server.getSession", get(session::get_session))
        .route(
            "/com.atproto.server.deleteSession",
            post(session::delete_session),
        )
        .route(
            "/com.atproto.server.refreshSession",
            post(session::refresh_session),
        )
        .route(
            "/com.atproto.server.confirmSignup",
            post(session::confirm_signup),
        )
        .route(
            "/com.atproto.server.resendVerification",
            post(session::resend_verification),
        )
        .route(
            "/com.atproto.server.getServiceAuth",
            get(service_auth::get_service_auth).layer(no_store.clone()),
        )
        .route(
            "/com.atproto.server.checkAccountStatus",
            get(account_status::check_account_status),
        )
        .route(
            "/com.atproto.server.activateAccount",
            post(account_status::activate_account),
        )
        .route(
            "/com.atproto.server.deactivateAccount",
            post(account_status::deactivate_account),
        )
        .route(
            "/com.atproto.server.requestAccountDelete",
            post(account_status::request_account_delete),
        )
        .route(
            "/com.atproto.server.deleteAccount",
            post(account_status::delete_account),
        )
        .route(
            "/com.atproto.server.requestPasswordReset",
            post(password::request_password_reset),
        )
        .route(
            "/com.atproto.server.resetPassword",
            post(password::reset_password),
        )
        .route(
            "/com.atproto.server.requestEmailUpdate",
            post(email::request_email_update),
        )
        .route(
            "/com.atproto.server.confirmEmail",
            post(email::confirm_email),
        )
        .route("/com.atproto.server.updateEmail", post(email::update_email))
        .route(
            "/com.atproto.server.reserveSigningKey",
            post(signing_key::reserve_signing_key),
        )
        .route(
            "/com.atproto.server.verifyMigrationEmail",
            post(verify_email::verify_migration_email),
        )
        .route(
            "/com.atproto.server.resendMigrationVerification",
            post(verify_email::resend_migration_verification),
        )
        .route(
            "/com.atproto.server.listAppPasswords",
            get(app_password::list_app_passwords),
        )
        .route(
            "/com.atproto.server.createAppPassword",
            post(app_password::create_app_password),
        )
        .route(
            "/com.atproto.server.revokeAppPassword",
            post(app_password::revoke_app_password),
        )
        .route(
            "/com.atproto.server.createInviteCode",
            post(invite::create_invite_code),
        )
        .route(
            "/com.atproto.server.createInviteCodes",
            post(invite::create_invite_codes),
        )
        .route(
            "/com.atproto.server.getAccountInviteCodes",
            get(invite::get_account_invite_codes).layer(no_store.clone()),
        )
        .route(
            "/com.atproto.server.createTotpSecret",
            post(totp::create_totp_secret),
        )
        .route("/com.atproto.server.enableTotp", post(totp::enable_totp))
        .route("/com.atproto.server.disableTotp", post(totp::disable_totp))
        .route(
            "/com.atproto.server.getTotpStatus",
            get(totp::get_totp_status),
        )
        .route(
            "/com.atproto.server.regenerateBackupCodes",
            post(totp::regenerate_backup_codes),
        )
        .route(
            "/com.atproto.server.startPasskeyRegistration",
            post(passkeys::start_passkey_registration),
        )
        .route(
            "/com.atproto.server.finishPasskeyRegistration",
            post(passkeys::finish_passkey_registration),
        )
        .route(
            "/com.atproto.server.listPasskeys",
            get(passkeys::list_passkeys),
        )
        .route(
            "/com.atproto.server.deletePasskey",
            post(passkeys::delete_passkey),
        )
        .route(
            "/com.atproto.server.updatePasskey",
            post(passkeys::update_passkey),
        )
}
