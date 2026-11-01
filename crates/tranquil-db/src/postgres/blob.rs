use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use tranquil_db_traits::{
    BlobBytesDeleter, BlobMetadata, BlobRepository, BlobStorageFuture, BlobWithTakedown, DbError,
    MissingBlobInfo,
};
use tranquil_types::{CidLink, Did, Tid};
use uuid::Uuid;

use super::col;
use super::user::map_sqlx_error;
use super::{column, column_vec};

pub struct PostgresBlobRepository {
    pool: PgPool,
}

impl PostgresBlobRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BlobRepository for PostgresBlobRepository {
    async fn upsert_blob(
        &self,
        cid: &CidLink,
        mime_type: &str,
        size_bytes: i64,
        storage_key: &str,
        store_bytes: BlobStorageFuture<'_>,
    ) -> Result<(), DbError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;
        sqlx::query!(
            r#"INSERT INTO blobs (cid, mime_type, size_bytes, storage_key)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT (cid) DO UPDATE SET created_at = NOW()"#,
            cid.as_str(),
            mime_type,
            size_bytes,
            storage_key
        )
        .execute(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        store_bytes.await.map_err(DbError::BlobStorage)?;

        tx.commit().await.map_err(map_sqlx_error)
    }

    async fn get_blob_metadata(&self, cid: &CidLink) -> Result<Option<BlobMetadata>, DbError> {
        let result = sqlx::query!(
            "SELECT storage_key, mime_type, size_bytes FROM blobs WHERE cid = $1",
            cid.as_str()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(result.map(|r| BlobMetadata {
            storage_key: r.storage_key,
            mime_type: r.mime_type,
            size_bytes: r.size_bytes,
        }))
    }

    async fn get_blob_with_takedown(
        &self,
        cid: &CidLink,
    ) -> Result<Option<BlobWithTakedown>, DbError> {
        let result = sqlx::query!(
            "SELECT cid, takedown_ref FROM blobs WHERE cid = $1",
            cid.as_str()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        result
            .map(|r| {
                Ok(BlobWithTakedown {
                    cid: column(r.cid, col::BLOBS_CID)?,
                    takedown_ref: r.takedown_ref,
                })
            })
            .transpose()
    }

    async fn get_referenced_blob(
        &self,
        repo_id: Uuid,
        cid: &CidLink,
    ) -> Result<Option<BlobMetadata>, DbError> {
        let result = sqlx::query!(
            r#"SELECT b.storage_key, b.mime_type, b.size_bytes
               FROM blobs b
               WHERE b.cid = $2
                 AND b.takedown_ref IS NULL
                 AND EXISTS (
                     SELECT 1 FROM record_blobs rb
                     WHERE rb.repo_id = $1 AND rb.blob_cid = b.cid
                 )"#,
            repo_id,
            cid.as_str()
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(result.map(|r| BlobMetadata {
            storage_key: r.storage_key,
            mime_type: r.mime_type,
            size_bytes: r.size_bytes,
        }))
    }

    async fn list_referenced_blobs(
        &self,
        repo_id: Uuid,
        cursor: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CidLink>, DbError> {
        let cursor_val = cursor.unwrap_or("");
        let results = sqlx::query_scalar!(
            r#"SELECT DISTINCT blob_cid FROM record_blobs
               WHERE repo_id = $1 AND blob_cid > $2
               ORDER BY blob_cid ASC
               LIMIT $3"#,
            repo_id,
            cursor_val,
            limit
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        column_vec(results, col::RECORD_BLOBS_BLOB_CID)
    }

    async fn list_referenced_blobs_since_rev(
        &self,
        repo_id: Uuid,
        did: &Did,
        since: &Tid,
    ) -> Result<Vec<CidLink>, DbError> {
        let results = sqlx::query_scalar!(
            r#"SELECT DISTINCT s.cid as "cid!"
               FROM (
                   SELECT unnest(blobs) AS cid
                   FROM repo_seq
                   WHERE did = $1 AND rev > $2 AND blobs IS NOT NULL
               ) s
               WHERE EXISTS (
                   SELECT 1 FROM record_blobs rb
                   WHERE rb.repo_id = $3 AND rb.blob_cid = s.cid
               )"#,
            did.as_str(),
            since.as_str(),
            repo_id
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        column_vec(results, col::REPO_SEQ_BLOBS)
    }

    async fn sum_blob_storage(&self) -> Result<i64, DbError> {
        let result = sqlx::query_scalar!(
            r#"SELECT COALESCE(SUM(size_bytes), 0)::BIGINT as "total!" FROM blobs"#
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(result)
    }

    async fn update_blob_takedown(
        &self,
        cid: &CidLink,
        takedown_ref: Option<&str>,
    ) -> Result<bool, DbError> {
        let result = sqlx::query!(
            "UPDATE blobs SET takedown_ref = $1 WHERE cid = $2",
            takedown_ref,
            cid.as_str()
        )
        .execute(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(result.rows_affected() > 0)
    }

    async fn list_missing_blobs(
        &self,
        repo_id: Uuid,
        cursor: Option<&str>,
        limit: i64,
    ) -> Result<Vec<MissingBlobInfo>, DbError> {
        let cursor_val = cursor.unwrap_or("");
        let results = sqlx::query!(
            r#"SELECT DISTINCT ON (rb.blob_cid) rb.blob_cid, rb.record_uri
               FROM record_blobs rb
               WHERE rb.repo_id = $1
                 AND rb.blob_cid > $2
                 AND NOT EXISTS (SELECT 1 FROM blobs b WHERE b.cid = rb.blob_cid)
               ORDER BY rb.blob_cid, rb.record_uri
               LIMIT $3"#,
            repo_id,
            cursor_val,
            limit
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        results
            .into_iter()
            .map(|r| {
                Ok(MissingBlobInfo {
                    blob_cid: column(r.blob_cid, col::RECORD_BLOBS_BLOB_CID)?,
                    record_uri: column(r.record_uri, col::RECORD_BLOBS_RECORD_URI)?,
                })
            })
            .collect()
    }

    async fn count_distinct_record_blobs(&self, repo_id: Uuid) -> Result<i64, DbError> {
        let result = sqlx::query_scalar!(
            r#"SELECT COUNT(DISTINCT blob_cid) as "count!" FROM record_blobs WHERE repo_id = $1"#,
            repo_id
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(result)
    }

    async fn count_stored_record_blobs(&self, repo_id: Uuid) -> Result<i64, DbError> {
        let result = sqlx::query_scalar!(
            r#"SELECT COUNT(DISTINCT rb.blob_cid) as "count!"
               FROM record_blobs rb
               JOIN blobs b ON b.cid = rb.blob_cid
               WHERE rb.repo_id = $1"#,
            repo_id
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        Ok(result)
    }

    async fn list_unreferenced_blobs(
        &self,
        uploaded_before: DateTime<Utc>,
        after: Option<&CidLink>,
        limit: i64,
    ) -> Result<Vec<CidLink>, DbError> {
        let after_val = after.map_or("", CidLink::as_str);
        let results = sqlx::query_scalar!(
            r#"SELECT b.cid FROM blobs b
                    WHERE b.created_at < $1
                      AND b.cid > $2
                      AND b.takedown_ref IS NULL
                      AND NOT EXISTS (SELECT 1 FROM record_blobs rb WHERE rb.blob_cid = b.cid)
                    ORDER BY b.cid ASC
                    LIMIT $3"#,
            uploaded_before,
            after_val,
            limit
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_sqlx_error)?;

        column_vec(results, col::BLOBS_CID)
    }

    async fn delete_unreferenced_blob(
        &self,
        cid: &CidLink,
        uploaded_before: DateTime<Utc>,
        delete_bytes: &BlobBytesDeleter,
    ) -> Result<bool, DbError> {
        let mut tx = self.pool.begin().await.map_err(map_sqlx_error)?;

        let storage_key = sqlx::query_scalar!(
            r#"SELECT b.storage_key FROM blobs b
                    WHERE b.cid = $1
                      AND b.created_at < $2
                      AND b.takedown_ref IS NULL
                      AND NOT EXISTS (SELECT 1 FROM record_blobs rb WHERE rb.blob_cid = b.cid)
                    FOR UPDATE SKIP LOCKED"#,
            cid.as_str(),
            uploaded_before
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_sqlx_error)?;

        let Some(storage_key) = storage_key else {
            return Ok(false);
        };

        delete_bytes(storage_key)
            .await
            .map_err(DbError::BlobStorage)?;

        sqlx::query!("DELETE FROM blobs WHERE cid = $1", cid.as_str())
            .execute(&mut *tx)
            .await
            .map_err(map_sqlx_error)?;

        tx.commit().await.map_err(map_sqlx_error)?;
        Ok(true)
    }
}
