pub mod admin_status;
pub mod connected_apps;
pub mod delegation;
pub mod email;
pub mod handle;
pub mod migration;
pub mod notification_prefs;
pub mod passkey_account;
pub mod password;
pub mod reauth;
pub mod server_config;
pub mod server_stats;
pub mod session;
pub mod signal;
pub mod trusted_devices;
pub mod verify_token;

pub fn xrpc_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::{get, post};

    axum::Router::new()
        .route(
            "/_identity.verifyHandleOwnership",
            post(handle::verify_handle_ownership),
        )
        .route(
            "/_admin.getServerStats",
            get(server_stats::get_server_stats),
        )
        .route(
            "/_admin.setAdminStatus",
            post(admin_status::set_admin_status),
        )
        .route("/_admin.getSignalStatus", get(signal::get_signal_status))
        .route("/_admin.linkSignalDevice", post(signal::link_signal_device))
        .route(
            "/_admin.unlinkSignalDevice",
            post(signal::unlink_signal_device),
        )
        .route("/_server.getConfig", get(server_config::get_server_config))
        .route(
            "/_admin.updateServerConfig",
            post(server_config::update_server_config),
        )
        .route(
            "/_account.getNotificationPrefs",
            get(notification_prefs::get_notification_prefs),
        )
        .route(
            "/_account.updateNotificationPrefs",
            post(notification_prefs::update_notification_prefs),
        )
        .route(
            "/_account.getNotificationHistory",
            get(notification_prefs::get_notification_history),
        )
        .route(
            "/_delegation.listControllers",
            get(delegation::list_controllers),
        )
        .route(
            "/_delegation.addController",
            post(delegation::add_controller),
        )
        .route(
            "/_delegation.removeController",
            post(delegation::remove_controller),
        )
        .route(
            "/_delegation.updateControllerScopes",
            post(delegation::update_controller_scopes),
        )
        .route(
            "/_delegation.listControlledAccounts",
            get(delegation::list_controlled_accounts),
        )
        .route("/_delegation.getAuditLog", get(delegation::get_audit_log))
        .route(
            "/_delegation.getScopePresets",
            get(delegation::get_scope_presets),
        )
        .route(
            "/_delegation.createDelegatedAccount",
            post(delegation::create_delegated_account),
        )
        .route(
            "/_delegation.resolveController",
            get(delegation::resolve_controller),
        )
        .route("/_account.listSessions", get(session::list_sessions))
        .route("/_account.revokeSession", post(session::revoke_session))
        .route(
            "/_account.revokeAllSessions",
            post(session::revoke_all_sessions),
        )
        .route(
            "/_account.listConnectedApps",
            get(connected_apps::list_connected_apps),
        )
        .route(
            "/_account.revokeAppChoices",
            post(connected_apps::revoke_app_choices),
        )
        .route("/_account.changePassword", post(password::change_password))
        .route("/_account.removePassword", post(password::remove_password))
        .route("/_account.setPassword", post(password::set_password))
        .route(
            "/_account.getPasswordStatus",
            get(password::get_password_status),
        )
        .route("/_account.getReauthStatus", get(reauth::get_reauth_status))
        .route("/_account.reauthPassword", post(reauth::reauth_password))
        .route("/_account.reauthTotp", post(reauth::reauth_totp))
        .route(
            "/_account.reauthPasskeyStart",
            post(reauth::reauth_passkey_start),
        )
        .route(
            "/_account.reauthPasskeyFinish",
            post(reauth::reauth_passkey_finish),
        )
        .route(
            "/_account.getLegacyLoginPreference",
            get(session::get_legacy_login_preference),
        )
        .route(
            "/_account.updateLegacyLoginPreference",
            post(session::update_legacy_login_preference),
        )
        .route("/_account.updateLocale", post(session::update_locale))
        .route(
            "/_account.listTrustedDevices",
            get(trusted_devices::list_trusted_devices),
        )
        .route(
            "/_account.revokeTrustedDevice",
            post(trusted_devices::revoke_trusted_device),
        )
        .route(
            "/_account.updateTrustedDevice",
            post(trusted_devices::update_trusted_device),
        )
        .route(
            "/_account.createPasskeyAccount",
            post(passkey_account::create_passkey_account),
        )
        .route(
            "/_account.startPasskeyRegistrationForSetup",
            post(passkey_account::start_passkey_registration_for_setup),
        )
        .route(
            "/_account.completePasskeySetup",
            post(passkey_account::complete_passkey_setup),
        )
        .route(
            "/_account.requestPasskeyRecovery",
            post(passkey_account::request_passkey_recovery),
        )
        .route(
            "/_account.recoverPasskeyAccount",
            post(passkey_account::recover_passkey_account),
        )
        .route(
            "/_account.updateDidDocument",
            post(migration::update_did_document),
        )
        .route("/_account.getDidDocument", get(migration::get_did_document))
        .route(
            "/_checkChannelVerified",
            post(email::check_channel_verified),
        )
        .route(
            "/_account.authorizeEmailUpdate",
            get(email::authorize_email_update),
        )
        .route(
            "/_account.checkEmailUpdateStatus",
            get(email::check_email_update_status),
        )
        .route("/_account.checkEmailInUse", post(email::check_email_in_use))
        .route(
            "/_account.confirmChannelVerification",
            post(verify_token::confirm_channel_verification),
        )
        .route("/_account.verifyToken", post(verify_token::verify_token))
}
