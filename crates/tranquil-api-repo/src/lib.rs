pub mod blob;
pub mod import;
pub mod meta;
pub mod record;
mod resolve;

pub use blob::{list_missing_blobs, upload_blob};
pub use import::import_repo;
pub use meta::describe_repo;
pub use record::{
    apply_writes, create_record, delete_record, get_record, list_records, put_record,
};

pub fn xrpc_routes() -> axum::Router<tranquil_pds::state::AppState> {
    use axum::routing::{get, post};

    let blob_body_limit =
        axum::extract::DefaultBodyLimit::max(tranquil_config::get().server.max_blob_size as usize);

    axum::Router::new()
        .route("/com.atproto.repo.createRecord", post(create_record))
        .route("/com.atproto.repo.putRecord", post(put_record))
        .route("/com.atproto.repo.getRecord", get(get_record))
        .route("/com.atproto.repo.deleteRecord", post(delete_record))
        .route("/com.atproto.repo.listRecords", get(list_records))
        .route("/com.atproto.repo.describeRepo", get(describe_repo))
        .route(
            "/com.atproto.repo.uploadBlob",
            post(upload_blob).layer(blob_body_limit),
        )
        .route("/com.atproto.repo.applyWrites", post(apply_writes))
        .route(
            "/com.atproto.repo.listMissingBlobs",
            get(list_missing_blobs),
        )
        .route(
            "/com.atproto.repo.importRepo",
            post(import_repo).layer(blob_body_limit),
        )
}
