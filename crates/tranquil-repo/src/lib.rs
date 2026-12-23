use bytes::Bytes;
use cid::Cid;
use jacquard_repo::error::RepoError;
use jacquard_repo::repo::CommitData;
use jacquard_repo::storage::BlockStore;
use multihash::Multihash;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use sqlx::types::chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

// When importing a large repo, including all blocks in a single statement
// exceeds the Postgres message size limit (1 GiB), resulting in an error.
// Therefore, the arrays are split into chunks of an appropriate size.
const PUT_MANY_CHUNK_BLOCKS: usize = 10_000;
const PUT_MANY_CHUNK_BYTES: usize = 64 * 1024 * 1024;

// Each chunk takes as many blocks as possible while their total size stays
// within PUT_MANY_CHUNK_BYTES, up to PUT_MANY_CHUNK_BLOCKS blocks.
// A block larger than PUT_MANY_CHUNK_BYTES gets a chunk of its own.
fn chunks_by_size<T>(
    items: &[T],
    size: impl Fn(&T) -> usize,
    max_items: usize,
    max_bytes: usize,
) -> impl Iterator<Item = &[T]> {
    let mut rest = items;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut bytes = 0;
        let len = rest
            .iter()
            .take(max_items)
            .take_while(|item| {
                bytes += size(item);
                bytes <= max_bytes
            })
            .count()
            .max(1);
        let (chunk, tail) = rest.split_at(len);
        rest = tail;
        Some(chunk)
    })
}

#[derive(Clone)]
pub struct PostgresBlockStore {
    pool: PgPool,
}

#[derive(Default)]
pub struct SweepCursor(Vec<u8>);

pub struct SweepPage {
    pub deleted: u64,
    pub next: Option<SweepCursor>,
}

impl PostgresBlockStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub async fn sweep_unreferenced(
        &self,
        written_before: DateTime<Utc>,
        after: &SweepCursor,
        limit: i64,
    ) -> Result<SweepPage, RepoError> {
        let row = sqlx::query!(
            r#"
                WITH page AS (
                    SELECT cid FROM blocks WHERE cid > $2 ORDER BY cid LIMIT $3
                ),
                swept AS (
                    DELETE FROM blocks b
                    USING page
                    WHERE b.cid = page.cid
                      AND b.created_at < $1
                      AND NOT EXISTS (SELECT 1 FROM user_blocks ub WHERE ub.block_cid =
    b.cid)
                    RETURNING b.cid
                )
                SELECT (SELECT cid FROM page ORDER BY cid DESC LIMIT 1) AS last,
                       (SELECT COUNT(*) FROM swept) AS "deleted!"
                "#,
            written_before,
            &after.0,
            limit
        )
        .fetch_one(&self.pool)
        .await
        .map_err(RepoError::storage)?;

        Ok(SweepPage {
            deleted: row.deleted.unsigned_abs(),
            next: row.last.map(SweepCursor),
        })
    }
}

impl BlockStore for PostgresBlockStore {
    async fn get(&self, cid: &Cid) -> Result<Option<Bytes>, RepoError> {
        let cid_bytes = cid.to_bytes();
        let row = sqlx::query!("SELECT data FROM blocks WHERE cid = $1", &cid_bytes)
            .fetch_optional(&self.pool)
            .await
            .map_err(RepoError::storage)?;
        match row {
            Some(row) => Ok(Some(Bytes::from(row.data))),
            None => Ok(None),
        }
    }

    async fn put(&self, data: &[u8]) -> Result<Cid, RepoError> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let hash = hasher.finalize();
        let multihash = Multihash::wrap(0x12, &hash).map_err(|e| {
            RepoError::storage(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to wrap multihash: {:?}", e),
            ))
        })?;
        let cid = Cid::new_v1(0x71, multihash);
        let cid_bytes = cid.to_bytes();
        sqlx::query!(
            r#"
            INSERT INTO blocks (cid, data) VALUES ($1, $2)
            ON CONFLICT (cid) DO UPDATE SET created_at = NOW()
            "#,
            &cid_bytes,
            data
        )
        .execute(&self.pool)
        .await
        .map_err(RepoError::storage)?;
        Ok(cid)
    }

    async fn has(&self, cid: &Cid) -> Result<bool, RepoError> {
        let cid_bytes = cid.to_bytes();
        let row = sqlx::query!("SELECT 1 as one FROM blocks WHERE cid = $1", &cid_bytes)
            .fetch_optional(&self.pool)
            .await
            .map_err(RepoError::storage)?;
        Ok(row.is_some())
    }

    async fn put_many(
        &self,
        blocks: impl IntoIterator<Item = (Cid, Bytes)> + Send,
    ) -> Result<(), RepoError> {
        let blocks: Vec<_> = blocks.into_iter().collect();
        if blocks.is_empty() {
            return Ok(());
        }
        for chunk in chunks_by_size(
            &blocks,
            |(_, d)| d.len(),
            PUT_MANY_CHUNK_BLOCKS,
            PUT_MANY_CHUNK_BYTES,
        ) {
            let cids: Vec<Vec<u8>> = chunk.iter().map(|(cid, _)| cid.to_bytes()).collect();
            let data: Vec<&[u8]> = chunk.iter().map(|(_, d)| d.as_ref()).collect();
            sqlx::query!(
                r#"
            INSERT INTO blocks (cid, data)
            SELECT DISTINCT ON (cid) cid, data
            FROM UNNEST($1::bytea[], $2::bytea[]) AS t(cid, data)
            ON CONFLICT (cid) DO UPDATE SET created_at = NOW()
            "#,
                &cids,
                &data as &[&[u8]]
            )
            .execute(&self.pool)
            .await
            .map_err(RepoError::storage)?;
        }
        Ok(())
    }

    async fn get_many(&self, cids: &[Cid]) -> Result<Vec<Option<Bytes>>, RepoError> {
        if cids.is_empty() {
            return Ok(Vec::new());
        }
        let cid_bytes: Vec<Vec<u8>> = cids.iter().map(|c| c.to_bytes()).collect();
        let rows = sqlx::query!(
            "SELECT cid, data FROM blocks WHERE cid = ANY($1)",
            &cid_bytes
        )
        .fetch_all(&self.pool)
        .await
        .map_err(RepoError::storage)?;
        let found: std::collections::HashMap<Vec<u8>, Bytes> = rows
            .into_iter()
            .map(|row| (row.cid, Bytes::from(row.data)))
            .collect();
        let results = cid_bytes
            .iter()
            .map(|cid| found.get(cid).cloned())
            .collect();
        Ok(results)
    }

    async fn apply_commit(&self, commit: CommitData) -> Result<(), RepoError> {
        self.put_many(commit.blocks).await?;
        Ok(())
    }
}

#[derive(Default)]
struct StagedBlocks {
    written: HashMap<Cid, Bytes>,
    lookup: HashMap<Cid, Bytes>,
    puts: Vec<(Cid, Bytes)>,
}

#[derive(Clone)]
pub struct TrackingBlockStore<S: BlockStore> {
    inner: S,
    staged: Arc<Mutex<StagedBlocks>>,
}

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

fn compute_dag_cbor_cid(data: &[u8]) -> Result<Cid, RepoError> {
    let hash = Sha256::digest(data);
    let multihash = Multihash::wrap(0x12, &hash).map_err(|e| {
        RepoError::storage(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Failed to wrap multihash: {e:?}"),
        ))
    })?;
    Ok(Cid::new_v1(0x71, multihash))
}

impl<S: BlockStore + Sync> TrackingBlockStore<S> {
    pub fn new(store: S) -> Self {
        Self {
            inner: store,
            staged: Arc::default(),
        }
    }

    pub fn take_written_blocks(&self) -> HashMap<Cid, Bytes> {
        std::mem::take(&mut lock_unpoisoned(&self.staged).written)
    }

    pub async fn flush_with(
        &self,
        extra: impl IntoIterator<Item = (Cid, Bytes)>,
    ) -> Result<Vec<Cid>, RepoError> {
        let puts = std::mem::take(&mut lock_unpoisoned(&self.staged).puts);
        let all: Vec<(Cid, Bytes)> = puts.into_iter().chain(extra).collect();
        if all.is_empty() {
            return Ok(Vec::new());
        }
        let cids: Vec<Cid> = all.iter().map(|(cid, _)| *cid).collect();
        self.inner.put_many(all).await?;
        Ok(cids)
    }
}

impl<S: BlockStore + Sync> BlockStore for TrackingBlockStore<S> {
    async fn get(&self, cid: &Cid) -> Result<Option<Bytes>, RepoError> {
        let staged = lock_unpoisoned(&self.staged).lookup.get(cid).cloned();
        match staged {
            Some(bytes) => Ok(Some(bytes)),
            None => self.inner.get(cid).await,
        }
    }

    async fn put(&self, data: &[u8]) -> Result<Cid, RepoError> {
        let cid = compute_dag_cbor_cid(data)?;
        let bytes = Bytes::copy_from_slice(data);
        let mut s = lock_unpoisoned(&self.staged);
        s.puts.push((cid, bytes.clone()));
        s.lookup.insert(cid, bytes.clone());
        s.written.insert(cid, bytes);
        Ok(cid)
    }

    async fn has(&self, cid: &Cid) -> Result<bool, RepoError> {
        let hit = lock_unpoisoned(&self.staged).lookup.contains_key(cid);
        if hit {
            Ok(true)
        } else {
            self.inner.has(cid).await
        }
    }

    async fn put_many(
        &self,
        blocks: impl IntoIterator<Item = (Cid, Bytes)> + Send,
    ) -> Result<(), RepoError> {
        let blocks: Vec<_> = blocks.into_iter().collect();
        let mut s = lock_unpoisoned(&self.staged);
        s.puts.extend(blocks.iter().cloned());
        s.lookup.extend(blocks.iter().cloned());
        s.written.extend(blocks);
        Ok(())
    }

    async fn get_many(&self, cids: &[Cid]) -> Result<Vec<Option<Bytes>>, RepoError> {
        let staged_hits: Vec<Option<Bytes>> = {
            let s = lock_unpoisoned(&self.staged);
            cids.iter().map(|cid| s.lookup.get(cid).cloned()).collect()
        };
        let missing: Vec<Cid> = cids
            .iter()
            .zip(&staged_hits)
            .filter_map(|(cid, hit)| hit.is_none().then_some(*cid))
            .collect();
        let mut fetched = if missing.is_empty() {
            Vec::new()
        } else {
            self.inner.get_many(&missing).await?
        }
        .into_iter();
        Ok(staged_hits
            .into_iter()
            .map(|hit| hit.or_else(|| fetched.next().flatten()))
            .collect())
    }

    async fn apply_commit(&self, commit: CommitData) -> Result<(), RepoError> {
        self.put_many(commit.blocks).await
    }
}

#[cfg(test)]
mod tests {
    use super::chunks_by_size;

    fn lens(sizes: &[usize], max_items: usize, max_bytes: usize) -> Vec<usize> {
        chunks_by_size(sizes, |s| *s, max_items, max_bytes)
            .map(<[usize]>::len)
            .collect()
    }

    #[test]
    fn splits_on_item_count() {
        assert_eq!(lens(&[1; 7], 3, 100), vec![3, 3, 1]);
    }

    #[test]
    fn splits_on_byte_size() {
        assert_eq!(lens(&[40, 40, 40, 40], 10, 100), vec![2, 2]);
    }

    #[test]
    fn oversized_item_gets_its_own_chunk() {
        assert_eq!(lens(&[10, 500, 10], 10, 100), vec![1, 1, 1]);
    }

    #[test]
    fn empty_input_yields_nothing() {
        assert_eq!(lens(&[], 10, 100), Vec::<usize>::new());
    }
}
