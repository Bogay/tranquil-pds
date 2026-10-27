use std::collections::{BTreeMap, BTreeSet};

use fjall::Keyspace;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use tranquil_types::CidLink;

use super::MetastoreError;
use super::encoding::{KeyBuilder, KeyReader};
use super::keys::{KeyTag, UserHash};
use super::repo_ops::{bytes_to_cid_link, cid_link_to_bytes};
use super::scan::{point_lookup, prefix_entries};

const RECORD_BLOBS_SCHEMA_VERSION: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RecordBlobsValue {
    blob_cid_bytes: Vec<Vec<u8>>,
}

impl RecordBlobsValue {
    fn serialize(&self) -> Vec<u8> {
        let payload =
            postcard::to_allocvec(self).expect("RecordBlobsValue serialization cannot fail");
        let mut buf = Vec::with_capacity(1 + payload.len());
        buf.push(RECORD_BLOBS_SCHEMA_VERSION);
        buf.extend_from_slice(&payload);
        buf
    }

    fn deserialize(bytes: &[u8]) -> Option<Self> {
        let (&version, payload) = bytes.split_first()?;
        match version {
            RECORD_BLOBS_SCHEMA_VERSION => postcard::from_bytes(payload).ok(),
            _ => None,
        }
    }
}

fn record_blobs_key(user_hash: UserHash, collection: &str, rkey: &str) -> SmallVec<[u8; 128]> {
    KeyBuilder::new()
        .tag(KeyTag::RECORD_BLOBS)
        .u64(user_hash.raw())
        .string(collection)
        .string(rkey)
        .build()
}

fn record_blobs_user_prefix(user_hash: UserHash) -> SmallVec<[u8; 128]> {
    KeyBuilder::new()
        .tag(KeyTag::RECORD_BLOBS)
        .u64(user_hash.raw())
        .build()
}

pub(super) fn record_blobs_prefix() -> SmallVec<[u8; 128]> {
    KeyBuilder::new().tag(KeyTag::RECORD_BLOBS).build()
}

fn record_blobs_by_cid_key(
    cid_str: &str,
    user_hash: UserHash,
    collection: &str,
    rkey: &str,
) -> SmallVec<[u8; 128]> {
    KeyBuilder::new()
        .tag(KeyTag::RECORD_BLOBS_BY_CID)
        .string(cid_str)
        .u64(user_hash.raw())
        .string(collection)
        .string(rkey)
        .build()
}

fn record_blobs_by_cid_user_prefix(cid_str: &str, user_hash: UserHash) -> SmallVec<[u8; 128]> {
    KeyBuilder::new()
        .tag(KeyTag::RECORD_BLOBS_BY_CID)
        .string(cid_str)
        .u64(user_hash.raw())
        .build()
}

fn stored_cids(repo_data: &Keyspace, key: &[u8]) -> Result<BTreeSet<CidLink>, MetastoreError> {
    point_lookup(
        repo_data,
        key,
        RecordBlobsValue::deserialize,
        "corrupt record_blobs value",
    )?
    .map_or(Ok(BTreeSet::new()), |v| {
        v.blob_cid_bytes
            .iter()
            .map(|b| bytes_to_cid_link(b))
            .collect()
    })
}

pub(super) fn stage_replace_record_blobs(
    batch: &mut fjall::OwnedWriteBatch,
    repo_data: &Keyspace,
    user_hash: UserHash,
    collection: &str,
    rkey: &str,
    blob_cids: &[CidLink],
) -> Result<(), MetastoreError> {
    let key = record_blobs_key(user_hash, collection, rkey);
    let previous = stored_cids(repo_data, key.as_slice())?;
    let next: BTreeSet<CidLink> = blob_cids.iter().cloned().collect();

    previous.difference(&next).for_each(|cid| {
        let reverse = record_blobs_by_cid_key(cid.as_str(), user_hash, collection, rkey);
        batch.remove(repo_data, reverse.as_slice());
    });
    next.difference(&previous).for_each(|cid| {
        let reverse = record_blobs_by_cid_key(cid.as_str(), user_hash, collection, rkey);
        batch.insert(repo_data, reverse.as_slice(), []);
    });

    match next.is_empty() {
        true => batch.remove(repo_data, key.as_slice()),
        false => {
            let value = RecordBlobsValue {
                blob_cid_bytes: next
                    .iter()
                    .map(cid_link_to_bytes)
                    .collect::<Result<_, _>>()?,
            };
            batch.insert(repo_data, key.as_slice(), value.serialize());
        }
    }
    Ok(())
}

pub(super) fn stage_remove_user_record_blobs(
    batch: &mut fjall::OwnedWriteBatch,
    repo_data: &Keyspace,
    user_hash: UserHash,
) -> Result<(), MetastoreError> {
    user_record_blobs(repo_data, user_hash)?
        .into_iter()
        .for_each(|((collection, rkey), cids)| {
            cids.iter().for_each(|cid| {
                let reverse = record_blobs_by_cid_key(cid.as_str(), user_hash, &collection, &rkey);
                batch.remove(repo_data, reverse.as_slice());
            });
            let key = record_blobs_key(user_hash, &collection, &rkey);
            batch.remove(repo_data, key.as_slice());
        });
    Ok(())
}

pub(super) fn user_record_blobs(
    repo_data: &Keyspace,
    user_hash: UserHash,
) -> Result<BTreeMap<(String, String), Vec<CidLink>>, MetastoreError> {
    prefix_entries(repo_data, record_blobs_user_prefix(user_hash).as_slice())
        .map(|entry| {
            let (key_bytes, val_bytes) = entry?;
            let mut reader = KeyReader::new(&key_bytes);
            let record = reader
                .tag()
                .and_then(|_| reader.u64())
                .and_then(|_| Some((reader.string()?, reader.string()?)))
                .ok_or(MetastoreError::CorruptData("corrupt record_blobs key"))?;
            let cids = RecordBlobsValue::deserialize(&val_bytes)
                .ok_or(MetastoreError::CorruptData("corrupt record_blobs value"))?
                .blob_cid_bytes
                .iter()
                .map(|b| bytes_to_cid_link(b))
                .collect::<Result<Vec<_>, _>>()?;
            Ok((record, cids))
        })
        .collect()
}

pub(super) fn user_blob_references(
    repo_data: &Keyspace,
    user_hash: UserHash,
) -> Result<BTreeMap<CidLink, (String, String)>, MetastoreError> {
    Ok(user_record_blobs(repo_data, user_hash)?
        .into_iter()
        .flat_map(|(record, cids)| cids.into_iter().map(move |cid| (cid, record.clone())))
        .fold(BTreeMap::new(), |mut acc, (cid, record)| {
            acc.entry(cid).or_insert(record);
            acc
        }))
}

pub(super) fn is_blob_referenced_by_user(
    repo_data: &Keyspace,
    cid: &CidLink,
    user_hash: UserHash,
) -> Result<bool, MetastoreError> {
    prefix_entries(
        repo_data,
        record_blobs_by_cid_user_prefix(cid.as_str(), user_hash).as_slice(),
    )
    .next()
    .transpose()
    .map(|entry| entry.is_some())
}
