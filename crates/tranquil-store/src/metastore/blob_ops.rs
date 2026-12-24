use std::sync::Arc;

use fjall::Keyspace;
use uuid::Uuid;

use super::MetastoreError;
use super::blobs::{BlobMetaValue, blob_by_cid_key, blob_by_cid_prefix};
use super::encoding::{KeyReader, exclusive_upper_bound};
use super::keys::UserHash;
use super::record_blobs::{
    is_blob_referenced, is_blob_referenced_by_user, list_user_blob_cids, user_blob_references,
};
use super::repo_meta::{RepoMetaValue, repo_meta_key};
use super::scan::{point_lookup, prefix_entries};
use super::user_hash::UserHashMap;
use tranquil_types::{AtUri, CidLink};

pub struct BlobOps {
    repo_data: Keyspace,
    user_hashes: Arc<UserHashMap>,
}

impl BlobOps {
    pub fn new(repo_data: Keyspace, user_hashes: Arc<UserHashMap>) -> Self {
        Self {
            repo_data,
            user_hashes,
        }
    }

    fn resolve_user_hash(&self, user_id: Uuid) -> Result<UserHash, MetastoreError> {
        self.user_hashes
            .get(&user_id)
            .ok_or(MetastoreError::InvalidInput("unknown user_id"))
    }

    fn get_blob_value(&self, cid: &CidLink) -> Result<Option<BlobMetaValue>, MetastoreError> {
        point_lookup(
            &self.repo_data,
            blob_by_cid_key(cid.as_str()).as_slice(),
            BlobMetaValue::deserialize,
            "corrupt blob value",
        )
    }

    pub fn upsert_blob(
        &self,
        cid: &CidLink,
        mime_type: &str,
        size_bytes: i64,
        storage_key: &str,
    ) -> Result<(), MetastoreError> {
        if size_bytes < 0 {
            return Err(MetastoreError::InvalidInput(
                "size_bytes must be non-negative",
            ));
        }
        let created_at_ms = chrono::Utc::now().timestamp_millis();
        let value = match self.get_blob_value(cid)? {
            Some(existing) => BlobMetaValue {
                created_at_ms,
                ..existing
            },
            None => BlobMetaValue {
                size_bytes,
                mime_type: mime_type.to_owned(),
                storage_key: storage_key.to_owned(),
                takedown_ref: None,
                created_at_ms,
            },
        };
        self.repo_data
            .insert(blob_by_cid_key(cid.as_str()).as_slice(), value.serialize())
            .map_err(MetastoreError::Fjall)
    }

    pub fn get_blob_metadata(
        &self,
        cid: &CidLink,
    ) -> Result<Option<tranquil_db_traits::BlobMetadata>, MetastoreError> {
        Ok(self.get_blob_value(cid)?.map(to_metadata))
    }

    pub fn get_blob_with_takedown(
        &self,
        cid: &CidLink,
    ) -> Result<Option<tranquil_db_traits::BlobWithTakedown>, MetastoreError> {
        Ok(self
            .get_blob_value(cid)?
            .map(|v| tranquil_db_traits::BlobWithTakedown {
                cid: cid.clone(),
                takedown_ref: v.takedown_ref,
            }))
    }

    pub fn get_referenced_blob(
        &self,
        repo_id: Uuid,
        cid: &CidLink,
    ) -> Result<Option<tranquil_db_traits::BlobMetadata>, MetastoreError> {
        let user_hash = self.resolve_user_hash(repo_id)?;
        match is_blob_referenced_by_user(&self.repo_data, cid, user_hash)? {
            true => Ok(self
                .get_blob_value(cid)?
                .filter(|v| v.takedown_ref.is_none())
                .map(to_metadata)),
            false => Ok(None),
        }
    }

    pub fn list_referenced_blobs(
        &self,
        repo_id: Uuid,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CidLink>, MetastoreError> {
        let user_hash = self.resolve_user_hash(repo_id)?;
        list_user_blob_cids(&self.repo_data, user_hash, cursor, limit)
    }

    pub fn filter_referenced_by_user(
        &self,
        repo_id: Uuid,
        cids: Vec<CidLink>,
    ) -> Result<Vec<CidLink>, MetastoreError> {
        let user_hash = self.resolve_user_hash(repo_id)?;
        cids.into_iter()
            .filter_map(
                |cid| match is_blob_referenced_by_user(&self.repo_data, &cid, user_hash) {
                    Ok(true) => Some(Ok(cid)),
                    Ok(false) => None,
                    Err(e) => Some(Err(e)),
                },
            )
            .collect()
    }

    pub fn sum_blob_storage(&self) -> Result<i64, MetastoreError> {
        let prefix = blob_by_cid_prefix();
        prefix_entries(&self.repo_data, prefix.as_slice()).try_fold(0i64, |acc, entry| {
            let (_, val_bytes) = entry?;
            let value = BlobMetaValue::deserialize(&val_bytes)
                .ok_or(MetastoreError::CorruptData("corrupt blob value in sum"))?;
            Ok(acc.saturating_add(value.size_bytes))
        })
    }

    pub fn update_blob_takedown(
        &self,
        cid: &CidLink,
        takedown_ref: Option<&str>,
    ) -> Result<bool, MetastoreError> {
        match self.get_blob_value(cid)? {
            Some(value) => {
                let updated = BlobMetaValue {
                    takedown_ref: takedown_ref.map(str::to_owned),
                    ..value
                };
                self.repo_data
                    .insert(
                        blob_by_cid_key(cid.as_str()).as_slice(),
                        updated.serialize(),
                    )
                    .map_err(MetastoreError::Fjall)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    pub fn list_missing_blobs(
        &self,
        repo_id: Uuid,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Vec<tranquil_db_traits::MissingBlobInfo>, MetastoreError> {
        let user_hash = self.resolve_user_hash(repo_id)?;
        let did = point_lookup(
            &self.repo_data,
            repo_meta_key(user_hash).as_slice(),
            RepoMetaValue::deserialize,
            "corrupt repo_meta value",
        )?
        .and_then(|meta| meta.did)
        .ok_or(MetastoreError::CorruptData("repo_meta missing DID field"))?;

        user_blob_references(&self.repo_data, user_hash)?
            .into_iter()
            .filter(|(cid, _)| cursor.is_none_or(|c| cid.as_str() > c))
            .filter_map(|(cid, record)| match self.get_blob_value(&cid) {
                Ok(Some(_)) => None,
                Ok(None) => Some(Ok((cid, record))),
                Err(e) => Some(Err(e)),
            })
            .take(limit)
            .map(|entry| {
                let (cid, (collection, rkey)) = entry?;
                let uri = AtUri::new(format!("at://{did}/{collection}/{rkey}"))
                    .map_err(|_| MetastoreError::CorruptData("corrupt record_blobs uri"))?;
                Ok(tranquil_db_traits::MissingBlobInfo {
                    blob_cid: cid,
                    record_uri: uri,
                })
            })
            .collect()
    }

    pub fn count_distinct_record_blobs(&self, repo_id: Uuid) -> Result<i64, MetastoreError> {
        let user_hash = self.resolve_user_hash(repo_id)?;
        let distinct = user_blob_references(&self.repo_data, user_hash)?.len();
        Ok(i64::try_from(distinct).unwrap_or(i64::MAX))
    }

    pub fn count_stored_record_blobs(&self, repo_id: Uuid) -> Result<i64, MetastoreError> {
        let user_hash = self.resolve_user_hash(repo_id)?;
        user_blob_references(&self.repo_data, user_hash)?
            .into_keys()
            .try_fold(0i64, |acc, cid| {
                let stored = self.get_blob_value(&cid)?.is_some();
                Ok(acc.saturating_add(i64::from(stored)))
            })
    }

    fn is_collectable(
        &self,
        cid: &CidLink,
        value: &BlobMetaValue,
        uploaded_before_ms: i64,
    ) -> Result<bool, MetastoreError> {
        Ok(value.created_at_ms < uploaded_before_ms
            && value.takedown_ref.is_none()
            && !is_blob_referenced(&self.repo_data, cid)?)
    }

    pub fn list_unreferenced_blobs(
        &self,
        uploaded_before_ms: i64,
        after: Option<&CidLink>,
        limit: usize,
    ) -> Result<Vec<CidLink>, MetastoreError> {
        let prefix = blob_by_cid_prefix();
        let upper = exclusive_upper_bound(prefix.as_slice())
            .expect("blob prefix always contains non-0xFF bytes");
        let start = match after {
            Some(cid) => exclusive_upper_bound(blob_by_cid_key(cid.as_str()).as_slice())
                .expect("blob key always contains non-0xFF bytes"),
            None => prefix,
        };

        self.repo_data
            .range(start.as_slice()..upper.as_slice())
            .map(|guard| {
                let (key_bytes, val_bytes) = guard.into_inner().map_err(MetastoreError::Fjall)?;
                let mut reader = KeyReader::new(&key_bytes);
                let cid = reader
                    .tag()
                    .and_then(|_| reader.string())
                    .and_then(|c| CidLink::new(&c).ok())
                    .ok_or(MetastoreError::CorruptData("corrupt blob key"))?;
                let value = BlobMetaValue::deserialize(&val_bytes)
                    .ok_or(MetastoreError::CorruptData("corrupt blob value"))?;
                Ok((cid, value))
            })
            .filter_map(|entry| {
                entry
                    .and_then(|(cid, value)| {
                        self.is_collectable(&cid, &value, uploaded_before_ms)
                            .map(|collectable| collectable.then_some(cid))
                    })
                    .transpose()
            })
            .take(limit)
            .collect()
    }

    pub fn unreferenced_blob_storage_key(
        &self,
        cid: &CidLink,
        uploaded_before_ms: i64,
    ) -> Result<Option<String>, MetastoreError> {
        match self.get_blob_value(cid)? {
            Some(value) if self.is_collectable(cid, &value, uploaded_before_ms)? => {
                Ok(Some(value.storage_key))
            }
            _ => Ok(None),
        }
    }

    pub fn remove_unreferenced_blob(
        &self,
        cid: &CidLink,
        uploaded_before_ms: i64,
    ) -> Result<bool, MetastoreError> {
        match self.unreferenced_blob_storage_key(cid, uploaded_before_ms)? {
            Some(_) => {
                self.repo_data
                    .remove(blob_by_cid_key(cid.as_str()).as_slice())
                    .map_err(MetastoreError::Fjall)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

fn to_metadata(value: BlobMetaValue) -> tranquil_db_traits::BlobMetadata {
    tranquil_db_traits::BlobMetadata {
        storage_key: value.storage_key,
        mime_type: value.mime_type,
        size_bytes: value.size_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metastore::partitions::Partition;
    use crate::metastore::record_blobs::stage_replace_record_blobs;
    use crate::metastore::{Metastore, MetastoreConfig};

    fn open_fresh() -> (tempfile::TempDir, Metastore) {
        let dir = tempfile::TempDir::new().unwrap();
        let ms = Metastore::open(
            dir.path(),
            MetastoreConfig {
                cache_size_bytes: 64 * 1024 * 1024,
            },
        )
        .unwrap();
        (dir, ms)
    }

    fn setup_user(ms: &Metastore, name: &str) -> (Uuid, UserHash) {
        let user_id = Uuid::new_v4();
        let user_hash = UserHash::from_did(&format!("did:plc:{name}"));
        let mut batch = ms.database().batch();
        ms.user_hashes()
            .stage_insert(&mut batch, user_id, user_hash)
            .unwrap();
        batch.commit().unwrap();
        (user_id, user_hash)
    }

    fn reference(ms: &Metastore, user_hash: UserHash, rkey: &str, cids: &[CidLink]) {
        let mut batch = ms.database().batch();
        stage_replace_record_blobs(
            &mut batch,
            ms.partition(Partition::RepoData),
            user_hash,
            "app.bsky.feed.post",
            rkey,
            cids,
        )
        .unwrap();
        batch.commit().unwrap();
    }

    fn test_cid_link(seed: u8) -> CidLink {
        let digest: [u8; 32] = std::array::from_fn(|i| seed.wrapping_add(i as u8));
        let mh = multihash::Multihash::<64>::wrap(0x12, &digest).unwrap();
        CidLink::from_cid(&cid::Cid::new_v1(0x55, mh))
    }

    #[test]
    fn reupload_keeps_first_metadata() {
        let (_dir, ms) = open_fresh();
        let ops = ms.blob_ops();
        let cid = test_cid_link(1);

        ops.upsert_blob(&cid, "image/png", 10, "k1").unwrap();
        ops.upsert_blob(&cid, "text/plain", 10, "k2").unwrap();

        let meta = ops.get_blob_metadata(&cid).unwrap().unwrap();
        assert_eq!(meta.mime_type, "image/png");
        assert_eq!(meta.storage_key, "k1");
    }

    #[test]
    fn referenced_blobs_list_once_per_cid_across_pages() {
        let (_dir, ms) = open_fresh();
        let ops = ms.blob_ops();
        let (user, hash) = setup_user(&ms, "a");
        let mut cids: Vec<CidLink> = (0..3).map(test_cid_link).collect();
        cids.sort();

        reference(&ms, hash, "r1", &cids);
        reference(&ms, hash, "r2", &cids[..1]);

        let first = ops.list_referenced_blobs(user, None, 2).unwrap();
        assert_eq!(first, cids[..2]);
        let rest = ops
            .list_referenced_blobs(user, Some(first[1].as_str()), 2)
            .unwrap();
        assert_eq!(rest, cids[2..]);

        reference(&ms, hash, "r1", &[]);
        assert_eq!(
            ops.list_referenced_blobs(user, None, 10).unwrap(),
            cids[..1]
        );
    }

    #[test]
    fn only_old_unreferenced_blobs_without_takedowns_are_collectable() {
        let (_dir, ms) = open_fresh();
        let ops = ms.blob_ops();
        let (_, hash) = setup_user(&ms, "a");
        let referenced = test_cid_link(10);
        let taken_down = test_cid_link(11);
        let unreferenced = test_cid_link(12);
        [&referenced, &taken_down, &unreferenced]
            .iter()
            .for_each(|cid| ops.upsert_blob(cid, "image/png", 10, "k").unwrap());
        reference(&ms, hash, "r1", std::slice::from_ref(&referenced));
        assert!(ops.update_blob_takedown(&taken_down, Some("mod")).unwrap());
        let later = chrono::Utc::now().timestamp_millis() + 1000;

        assert!(ops.list_unreferenced_blobs(0, None, 10).unwrap().is_empty());
        assert_eq!(
            ops.list_unreferenced_blobs(later, None, 10).unwrap(),
            vec![unreferenced.clone()]
        );
        assert!(
            ops.list_unreferenced_blobs(later, Some(&unreferenced), 10)
                .unwrap()
                .is_empty()
        );

        assert!(!ops.remove_unreferenced_blob(&referenced, later).unwrap());
        assert!(!ops.remove_unreferenced_blob(&taken_down, later).unwrap());
        assert!(ops.remove_unreferenced_blob(&unreferenced, later).unwrap());
        assert!(ops.get_blob_metadata(&unreferenced).unwrap().is_none());
    }

    #[test]
    fn a_blob_is_collectable_after_its_last_reference_goes() {
        let (_dir, ms) = open_fresh();
        let ops = ms.blob_ops();
        let (_, hash_a) = setup_user(&ms, "a");
        let (_, hash_b) = setup_user(&ms, "b");
        let cid = test_cid_link(13);
        ops.upsert_blob(&cid, "image/png", 10, "k").unwrap();
        reference(&ms, hash_a, "r1", std::slice::from_ref(&cid));
        reference(&ms, hash_b, "r1", std::slice::from_ref(&cid));
        let later = chrono::Utc::now().timestamp_millis() + 1000;

        reference(&ms, hash_a, "r1", &[]);
        assert!(
            ops.list_unreferenced_blobs(later, None, 10)
                .unwrap()
                .is_empty()
        );

        reference(&ms, hash_b, "r1", &[]);
        assert_eq!(
            ops.list_unreferenced_blobs(later, None, 10).unwrap(),
            vec![cid]
        );
    }

    #[test]
    fn referenced_blob_is_served_only_for_referencing_repos() {
        let (_dir, ms) = open_fresh();
        let ops = ms.blob_ops();
        let (user_a, hash_a) = setup_user(&ms, "a");
        let (user_b, _) = setup_user(&ms, "b");
        let cid = test_cid_link(2);

        ops.upsert_blob(&cid, "image/png", 10, "k").unwrap();
        reference(&ms, hash_a, "r1", std::slice::from_ref(&cid));

        assert!(ops.get_referenced_blob(user_a, &cid).unwrap().is_some());
        assert!(ops.get_referenced_blob(user_b, &cid).unwrap().is_none());
        assert_eq!(
            ops.list_referenced_blobs(user_a, None, 10).unwrap(),
            vec![cid.clone()]
        );

        ops.update_blob_takedown(&cid, Some("mod")).unwrap();
        assert!(ops.get_referenced_blob(user_a, &cid).unwrap().is_none());
    }
}
