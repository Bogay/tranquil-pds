use bytes::Bytes;
use cid::Cid;
use futures::TryStreamExt;
use ipld_core::ipld::Ipld;
use iroh_car::CarReader;
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::sync::Arc;
use thiserror::Error;
use tracing::debug;
use tranquil_db_traits::{ImportBlock, ImportRecord, ImportRepoError, RepoRepository};
use tranquil_types::{CidLink, Nsid, Rkey};
use uuid::Uuid;

#[derive(Error, Debug)]
pub enum ImportError {
    #[error("CAR parsing error: {0}")]
    CarParse(String),
    #[error("Expected exactly one root in CAR file")]
    InvalidRootCount,
    #[error("Block not found: {0}")]
    BlockNotFound(String),
    #[error("Invalid CBOR: {0}")]
    InvalidCbor(String),
    #[error("Database error: {0}")]
    Database(String),
    #[error("Import size limit exceeded")]
    SizeLimitExceeded,
    #[error("Repo not found")]
    RepoNotFound,
    #[error("Concurrent modification detected")]
    ConcurrentModification,
    #[error("Invalid commit structure: {0}")]
    InvalidCommit(String),
    #[error("Verification failed: {0}")]
    VerificationFailed(#[from] super::verify::VerifyError),
    #[error("DID mismatch: CAR is for {car_did}, but authenticated as {auth_did}")]
    DidMismatch { car_did: String, auth_did: String },
}

impl From<ImportRepoError> for ImportError {
    fn from(e: ImportRepoError) -> Self {
        match e {
            ImportRepoError::RepoNotFound => ImportError::RepoNotFound,
            ImportRepoError::ConcurrentModification => ImportError::ConcurrentModification,
            ImportRepoError::Database(msg) => ImportError::Database(msg),
        }
    }
}

#[derive(Debug, Clone)]
pub struct BlobRef {
    pub cid: CidLink,
    pub mime_type: Option<String>,
}

pub async fn parse_car(data: &[u8]) -> Result<(Cid, HashMap<Cid, Bytes>), ImportError> {
    let cursor = Cursor::new(data);
    let reader = CarReader::new(cursor)
        .await
        .map_err(|e| ImportError::CarParse(e.to_string()))?;
    let header = reader.header();
    let roots = header.roots();
    if roots.len() != 1 {
        return Err(ImportError::InvalidRootCount);
    }
    let root = roots[0];
    let blocks: HashMap<Cid, Bytes> = reader
        .stream()
        .map_err(|e| ImportError::CarParse(e.to_string()))
        .map_ok(|(cid, block)| (cid, Bytes::from(block)))
        .try_collect()
        .await?;
    if !blocks.contains_key(&root) {
        return Err(ImportError::BlockNotFound(root.to_string()));
    }
    Ok((root, blocks))
}

pub fn find_blob_refs_ipld(value: &Ipld) -> Vec<BlobRef> {
    match value {
        Ipld::List(arr) => arr.iter().flat_map(find_blob_refs_ipld).collect(),
        Ipld::Map(obj) => {
            if let Some(Ipld::String(type_str)) = obj.get("$type")
                && type_str == "blob"
            {
                let cid_str = if let Some(Ipld::Link(link_cid)) = obj.get("ref") {
                    Some(CidLink::from(link_cid))
                } else if let Some(Ipld::Map(ref_obj)) = obj.get("ref")
                    && let Some(Ipld::String(link)) = ref_obj.get("$link")
                {
                    CidLink::new(link.as_str()).ok()
                } else {
                    None
                };

                if let Some(cid) = cid_str {
                    let mime = obj.get("mimeType").and_then(|v| {
                        if let Ipld::String(s) = v {
                            Some(s.clone())
                        } else {
                            None
                        }
                    });
                    return vec![BlobRef {
                        cid,
                        mime_type: mime,
                    }];
                }
            }
            obj.values().flat_map(find_blob_refs_ipld).collect()
        }
        _ => vec![],
    }
}

pub fn extract_links(value: &Ipld, links: &mut Vec<Cid>) {
    match value {
        Ipld::Link(cid) => {
            links.push(*cid);
        }
        Ipld::Map(map) => {
            map.values().for_each(|v| extract_links(v, links));
        }
        Ipld::List(arr) => {
            arr.iter().for_each(|v| extract_links(v, links));
        }
        _ => {}
    }
}

#[derive(Debug)]
pub struct ImportedRecord {
    pub collection: Nsid,
    pub rkey: Rkey,
    pub cid: Cid,
    pub blob_refs: Vec<BlobRef>,
}

fn read_mst(
    blocks: &HashMap<Cid, Bytes>,
    root_cid: &Cid,
) -> Result<(Vec<ImportedRecord>, Vec<Cid>), ImportError> {
    let mut records = Vec::new();
    let mut visited_nodes = HashSet::new();
    let mut block_refs = Vec::new();
    read_mst_node(
        blocks,
        root_cid,
        &mut records,
        &mut visited_nodes,
        &mut block_refs,
    )?;
    Ok((records, block_refs))
}

fn read_mst_node(
    blocks: &HashMap<Cid, Bytes>,
    cid: &Cid,
    records: &mut Vec<ImportedRecord>,
    visited_nodes: &mut HashSet<Cid>,
    block_refs: &mut Vec<Cid>,
) -> Result<(), ImportError> {
    use super::mst::{entries, left_child, parse_mst_entry, reconstruct_key};

    if !visited_nodes.insert(*cid) {
        return Err(ImportError::InvalidCommit(format!(
            "MST node referenced more than once: {cid}"
        )));
    }
    let block = blocks
        .get(cid)
        .ok_or_else(|| ImportError::BlockNotFound(cid.to_string()))?;
    block_refs.push(*cid);
    let node: Ipld = serde_ipld_dagcbor::from_slice(block)
        .map_err(|e| ImportError::InvalidCbor(e.to_string()))?;

    if let Some(left_cid) = left_child(&node) {
        read_mst_node(blocks, &left_cid, records, visited_nodes, block_refs)?;
    }

    let mut current_key = Vec::new();

    if let Some(entry_list) = entries(&node) {
        entry_list
            .iter()
            .filter_map(parse_mst_entry)
            .try_for_each(|entry| {
                if let Some(ref suffix) = entry.key_suffix {
                    reconstruct_key(&mut current_key, entry.prefix_len, suffix);
                }

                if let Some(tree_cid) = entry.subtree {
                    read_mst_node(blocks, &tree_cid, records, visited_nodes, block_refs)?;
                }

                if let Some(record_cid) = entry.value
                    && let Some(record_block) = blocks.get(&record_cid)
                {
                    block_refs.push(record_cid);
                    if let Ok(full_key) = String::from_utf8(current_key.clone())
                        && let Ok(record_value) = serde_ipld_dagcbor::from_slice::<Ipld>(record_block)
                    {
                        let blob_refs = find_blob_refs_ipld(&record_value);
                        let parts: Vec<&str> = full_key.split('/').collect();
                        let parsed = if parts.len() >= 2 {
                            Nsid::new(parts[..parts.len() - 1].join("/"))
                                .ok()
                                .zip(Rkey::new(parts[parts.len() - 1].to_string()).ok())
                        } else {
                            None
                        };
                        match parsed {
                            Some((collection, rkey)) => records.push(ImportedRecord {
                                collection,
                                rkey,
                                cid: record_cid,
                                blob_refs,
                            }),
                            None => tracing::warn!(
                                key = %full_key,
                                "skipping a CAR record whose MST key isn't a valid collection/rkey pair"
                            ),
                        }
                    }
                }

                Ok::<_, ImportError>(())
            })?;
    }
    Ok(())
}

const MAX_IMPORT_REV_DRIFT: std::time::Duration = std::time::Duration::from_secs(300);

pub struct PreparedImport {
    pub records: Vec<ImportedRecord>,
    pub data_cid: crate::cid_types::MstRootCid,
    pub rev: tranquil_types::Tid,
    blocks: Vec<ImportBlock>,
}

fn extract_commit_info(
    commit: &Ipld,
) -> Result<(crate::cid_types::MstRootCid, tranquil_types::Tid), ImportError> {
    let obj = match commit {
        Ipld::Map(m) => m,
        _ => {
            return Err(ImportError::InvalidCommit(
                "Commit must be a map".to_string(),
            ));
        }
    };
    let raw_data_cid = obj
        .get("data")
        .and_then(|d| match d {
            Ipld::Link(cid) => Some(*cid),
            _ => None,
        })
        .ok_or_else(|| ImportError::InvalidCommit("Missing data field".to_string()))?;
    let data_cid = crate::cid_types::MstRootCid::try_new(raw_data_cid)
        .map_err(|e| ImportError::InvalidCommit(e.to_string()))?;
    let raw_rev = obj
        .get("rev")
        .and_then(|r| match r {
            Ipld::String(s) => Some(s.as_str()),
            _ => None,
        })
        .ok_or_else(|| ImportError::InvalidCommit("Missing rev field".to_string()))?;
    let rev = tranquil_types::Tid::new(raw_rev)
        .map_err(|_| ImportError::InvalidCommit(format!("Invalid commit rev: {raw_rev}")))?;
    if rev.exceeds_future_drift(MAX_IMPORT_REV_DRIFT) {
        return Err(ImportError::InvalidCommit(format!(
            "Commit rev {rev} is too far in the future"
        )));
    }
    Ok((data_cid, rev))
}

pub fn prepare_import(
    root: Cid,
    blocks: HashMap<Cid, Bytes>,
    max_blocks: usize,
) -> Result<PreparedImport, ImportError> {
    if blocks.len() > max_blocks {
        return Err(ImportError::SizeLimitExceeded);
    }
    let root_block = blocks
        .get(&root)
        .ok_or_else(|| ImportError::BlockNotFound(root.to_string()))?;
    let commit: Ipld = serde_ipld_dagcbor::from_slice(root_block)
        .map_err(|e| ImportError::InvalidCbor(e.to_string()))?;
    let (data_cid, rev) = extract_commit_info(&commit)?;
    let (records, block_refs) = read_mst(&blocks, data_cid.as_cid())?;
    let import_blocks: Vec<ImportBlock> = block_refs
        .into_iter()
        .filter_map(|cid| {
            blocks.get(&cid).map(|data| ImportBlock {
                cid_bytes: cid.to_bytes(),
                data: data.to_vec(),
            })
        })
        .collect();
    Ok(PreparedImport {
        records,
        data_cid,
        rev,
        blocks: import_blocks,
    })
}

pub async fn apply_import(
    repo_repo: &Arc<dyn RepoRepository>,
    user_id: Uuid,
    prepared: PreparedImport,
    expected_root_cid: Option<&CidLink>,
) -> Result<usize, ImportError> {
    let block_count = prepared.blocks.len();
    let record_count = prepared.records.len();
    debug!(
        "Importing {} blocks and {} records for user {}",
        block_count, record_count, user_id
    );

    let import_records: Vec<ImportRecord> = prepared
        .records
        .into_iter()
        .map(|r| ImportRecord {
            collection: r.collection,
            rkey: r.rkey,
            record_cid: CidLink::from_cid(&r.cid),
            blob_cids: r.blob_refs.into_iter().map(|b| b.cid).collect(),
        })
        .collect();

    repo_repo
        .import_repo_data(user_id, prepared.blocks, import_records, expected_root_cid)
        .await?;

    debug!(
        "Successfully imported {} blocks and {} records",
        block_count, record_count
    );
    Ok(record_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_find_nested_blob_refs_and_skip_blobless_records() {
        let cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        let blob = serde_json::json!({
            "$type": "blob",
            "ref": { "$link": cid },
            "mimeType": "image/jpeg",
            "size": 12345
        });
        let deep = (0..40).fold(blob, |inner, _| serde_json::json!({ "nested": inner }));
        let found = find_blob_refs_ipld(&crate::util::json_to_ipld(&deep));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].cid, cid);
        assert_eq!(found[0].mime_type.as_deref(), Some("image/jpeg"));

        let empty = crate::util::json_to_ipld(&serde_json::json!({
            "$type": "app.bsky.feed.post",
            "text": "Hello world"
        }));
        assert!(find_blob_refs_ipld(&empty).is_empty());
    }

    #[test]
    fn should_keep_duplicate_leaf_refs_and_error_out_on_mst_cycles() {
        use jacquard_repo::mst::util::compute_cid;
        use std::collections::BTreeMap;

        let cbor_block = |ipld: Ipld| {
            let block = Bytes::from(serde_ipld_dagcbor::to_vec(&ipld).unwrap());
            (compute_cid(&block).unwrap(), block)
        };
        let (rec_cid, rec_block) = cbor_block(Ipld::Map(BTreeMap::from([(
            "$type".into(),
            Ipld::String("app.bsky.feed.post".into()),
        )])));
        let entries = ["app.bsky.feed.post/r1", "app.bsky.feed.post/r2"]
            .into_iter()
            .map(|k| {
                Ipld::Map(BTreeMap::from([
                    ("p".into(), Ipld::Integer(0)),
                    ("k".into(), Ipld::Bytes(k.as_bytes().to_vec())),
                    ("v".into(), Ipld::Link(rec_cid)),
                    ("t".into(), Ipld::Null),
                ]))
            })
            .collect();
        let (mst_cid, mst_node) = cbor_block(Ipld::Map(BTreeMap::from([
            ("l".into(), Ipld::Null),
            ("e".into(), Ipld::List(entries)),
        ])));
        let (commit_cid, commit_block) = cbor_block(Ipld::Map(BTreeMap::from([
            ("data".into(), Ipld::Link(mst_cid)),
            (
                "rev".into(),
                Ipld::String(tranquil_types::Tid::now().into_inner()),
            ),
        ])));
        let (unused_cid, unused) = cbor_block(Ipld::String("unused".into()));

        let prepared = prepare_import(
            commit_cid,
            HashMap::from([
                (commit_cid, commit_block.clone()),
                (mst_cid, mst_node),
                (rec_cid, rec_block),
                (unused_cid, unused),
            ]),
            100,
        )
        .unwrap();
        assert_eq!(prepared.records.len(), 2);
        assert_eq!(
            prepared
                .blocks
                .iter()
                .filter(|b| b.cid_bytes == rec_cid.to_bytes())
                .count(),
            2
        );
        assert!(
            !prepared
                .blocks
                .iter()
                .any(|b| b.cid_bytes == unused_cid.to_bytes())
        );

        let (_, cyclic_node) = cbor_block(Ipld::Map(BTreeMap::from([
            ("l".into(), Ipld::Link(mst_cid)),
            ("e".into(), Ipld::List(vec![])),
        ])));
        let cyclic = HashMap::from([(commit_cid, commit_block), (mst_cid, cyclic_node)]);
        assert!(matches!(
            prepare_import(commit_cid, cyclic, 100),
            Err(ImportError::InvalidCommit(_))
        ));
    }
}
