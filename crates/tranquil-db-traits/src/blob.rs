use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;
use tranquil_types::{AtUri, CidLink, Did, Tid};
use uuid::Uuid;

use crate::DbError;

pub const RECORD_BLOB_REFS_COMPLETE_KEY: &str = "record_blob_refs_complete";

pub type BlobStorageFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub type BlobBytesDeleter = dyn Fn(String) -> BlobStorageFuture<'static> + Send + Sync;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobMetadata {
    pub storage_key: String,
    pub mime_type: String,
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobWithTakedown {
    pub cid: CidLink,
    pub takedown_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MissingBlobInfo {
    pub blob_cid: CidLink,
    pub record_uri: AtUri,
}

#[async_trait]
pub trait BlobRepository: Send + Sync {
    async fn upsert_blob(
        &self,
        cid: &CidLink,
        mime_type: &str,
        size_bytes: i64,
        storage_key: &str,
        store_bytes: BlobStorageFuture<'_>,
    ) -> Result<(), DbError>;

    async fn get_blob_metadata(&self, cid: &CidLink) -> Result<Option<BlobMetadata>, DbError>;

    async fn get_blob_with_takedown(
        &self,
        cid: &CidLink,
    ) -> Result<Option<BlobWithTakedown>, DbError>;

    async fn get_referenced_blob(
        &self,
        repo_id: Uuid,
        cid: &CidLink,
    ) -> Result<Option<BlobMetadata>, DbError>;

    async fn list_referenced_blobs(
        &self,
        repo_id: Uuid,
        cursor: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CidLink>, DbError>;

    async fn list_referenced_blobs_since_rev(
        &self,
        repo_id: Uuid,
        did: &Did,
        since: &Tid,
    ) -> Result<Vec<CidLink>, DbError>;

    async fn sum_blob_storage(&self) -> Result<i64, DbError>;

    async fn update_blob_takedown(
        &self,
        cid: &CidLink,
        takedown_ref: Option<&str>,
    ) -> Result<bool, DbError>;

    async fn list_missing_blobs(
        &self,
        repo_id: Uuid,
        cursor: Option<&str>,
        limit: i64,
    ) -> Result<Vec<MissingBlobInfo>, DbError>;

    async fn count_distinct_record_blobs(&self, repo_id: Uuid) -> Result<i64, DbError>;

    async fn count_stored_record_blobs(&self, repo_id: Uuid) -> Result<i64, DbError>;

    async fn list_unreferenced_blobs(
        &self,
        uploaded_before: DateTime<Utc>,
        after: Option<&CidLink>,
        limit: i64,
    ) -> Result<Vec<CidLink>, DbError>;

    async fn delete_unreferenced_blob(
        &self,
        cid: &CidLink,
        uploaded_before: DateTime<Utc>,
        delete_bytes: &BlobBytesDeleter,
    ) -> Result<bool, DbError>;
}
