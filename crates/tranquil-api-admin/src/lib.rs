pub mod account;
pub mod invite;
pub mod status;

pub use account::{
    delete_account, get_account_info, get_account_infos, search_accounts, send_email,
    update_account_email, update_account_handle, update_account_password,
};
pub use invite::{
    disable_account_invites, disable_invite_codes, enable_account_invites, get_invite_codes,
};
pub use status::{get_subject_status, update_subject_status};

pub fn xrpc_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::{get, post};

    let no_store = axum::middleware::map_response(tranquil_pds::cache_policy::no_store);

    axum::Router::new()
        .route(
            "/com.atproto.admin.getAccountInfo",
            get(get_account_info).layer(no_store.clone()),
        )
        .route(
            "/com.atproto.admin.getAccountInfos",
            get(get_account_infos).layer(no_store.clone()),
        )
        .route("/com.atproto.admin.searchAccounts", get(search_accounts))
        .route("/com.atproto.admin.deleteAccount", post(delete_account))
        .route(
            "/com.atproto.admin.updateAccountEmail",
            post(update_account_email),
        )
        .route(
            "/com.atproto.admin.updateAccountHandle",
            post(update_account_handle),
        )
        .route(
            "/com.atproto.admin.updateAccountPassword",
            post(update_account_password),
        )
        .route(
            "/com.atproto.admin.getInviteCodes",
            get(get_invite_codes).layer(no_store.clone()),
        )
        .route(
            "/com.atproto.admin.disableAccountInvites",
            post(disable_account_invites),
        )
        .route(
            "/com.atproto.admin.enableAccountInvites",
            post(enable_account_invites),
        )
        .route(
            "/com.atproto.admin.disableInviteCodes",
            post(disable_invite_codes),
        )
        .route(
            "/com.atproto.admin.getSubjectStatus",
            get(get_subject_status),
        )
        .route(
            "/com.atproto.admin.updateSubjectStatus",
            post(update_subject_status),
        )
        .route("/com.atproto.admin.sendEmail", post(send_email))
}
