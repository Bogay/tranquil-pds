use anyhow::Context;
use cid::Cid;
use iroh_car::CarHeader;
use jacquard_repo::storage::BlockStore;
use std::io::Write;

use crate::repo::AnyBlockStore;
use crate::repo_ops::collect_current_repo_blocks;

#[derive(Debug)]
pub enum CarEncodeError {
    CborEncodeFailed(String),
}

impl std::fmt::Display for CarEncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CborEncodeFailed(e) => write!(f, "Failed to encode CAR header: {}", e),
        }
    }
}

impl std::error::Error for CarEncodeError {}

pub fn write_varint<W: Write>(mut writer: W, mut value: u64) -> std::io::Result<()> {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        writer.write_all(&[byte])?;
        if value == 0 {
            break;
        }
    }
    Ok(())
}

pub fn ld_write<W: Write>(mut writer: W, data: &[u8]) -> std::io::Result<()> {
    write_varint(
        &mut writer,
        u64::try_from(data.len()).expect("len fits u64"),
    )?;
    writer.write_all(data)?;
    Ok(())
}

pub fn encode_car_header_with_root(root_cid: Option<&Cid>) -> Result<Vec<u8>, CarEncodeError> {
    let roots = root_cid.map_or_else(Vec::new, |cid| vec![*cid]);
    let header = CarHeader::new_v1(roots);
    let header_cbor = header
        .encode()
        .map_err(|e| CarEncodeError::CborEncodeFailed(format!("{:?}", e)))?;
    let mut result = Vec::new();
    write_varint(
        &mut result,
        u64::try_from(header_cbor.len()).expect("len fits u64"),
    )
    .expect("Writing to Vec<u8> should never fail");
    result.extend_from_slice(&header_cbor);
    Ok(result)
}

pub fn encode_car_header(root_cid: &Cid) -> Result<Vec<u8>, CarEncodeError> {
    encode_car_header_with_root(Some(root_cid))
}

pub fn encode_car_header_null_root() -> Result<Vec<u8>, CarEncodeError> {
    encode_car_header_with_root(None)
}

pub fn encode_car_block(cid: &Cid, block: &[u8]) -> Vec<u8> {
    let cid_bytes = cid.to_bytes();
    let total_len = cid_bytes.len() + block.len();
    let mut buf = Vec::with_capacity(10 + total_len);
    write_varint(&mut buf, u64::try_from(total_len).unwrap_or(u64::MAX))
        .unwrap_or_else(|_| unreachable!());
    buf.extend_from_slice(&cid_bytes);
    buf.extend_from_slice(block);
    buf
}

const CAR_BLOCK_BATCH_SIZE: usize = 500;

#[derive(Debug)]
pub enum RepoCarError {
    MissingBlocks(Vec<Cid>),
    Source(anyhow::Error),
}

impl RepoCarError {
    pub fn is_repairable(&self) -> bool {
        match self {
            Self::MissingBlocks(_) => true,
            Self::Source(e) => {
                crate::api::error::ApiError::detail_is_repo_corruption(&format!("{e:#}"))
            }
        }
    }
}

impl std::fmt::Display for RepoCarError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingBlocks(cids) => write!(
                f,
                "repo CAR is incomplete: {} block(s) referenced by the MST are missing from storage. First 5: {}",
                cids.len(),
                cids.iter()
                    .take(5)
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::Source(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for RepoCarError {}

impl From<anyhow::Error> for RepoCarError {
    fn from(e: anyhow::Error) -> Self {
        Self::Source(e)
    }
}

pub async fn generate_repo_car(
    block_store: &AnyBlockStore,
    head_cid: &Cid,
) -> Result<Vec<u8>, RepoCarError> {
    let block_cids_bytes = collect_current_repo_blocks(block_store, head_cid)
        .await?
        .block_cids;
    let block_cids: Vec<Cid> = block_cids_bytes
        .iter()
        .filter_map(|b| match Cid::try_from(b.as_slice()) {
            Ok(cid) => Some(cid),
            Err(e) => {
                tracing::warn!(error = %e, "skipping unparseable CID in CAR generation");
                None
            }
        })
        .collect();

    let mut car_bytes = encode_car_header(head_cid).context("Failed to encode CAR header")?;

    for chunk in block_cids.chunks(CAR_BLOCK_BATCH_SIZE) {
        let blocks = block_store
            .get_many(chunk)
            .await
            .context("Failed to fetch blocks")?;

        let missing: Vec<Cid> = chunk
            .iter()
            .zip(blocks.iter())
            .filter_map(|(cid, block_opt)| block_opt.is_none().then_some(*cid))
            .collect();
        if !missing.is_empty() {
            return Err(RepoCarError::MissingBlocks(missing));
        }

        chunk
            .iter()
            .zip(blocks.iter())
            .filter_map(|(cid, block_opt)| block_opt.as_ref().map(|block| (cid, block)))
            .for_each(|(cid, block)| car_bytes.extend(encode_car_block(cid, block)));
    }

    Ok(car_bytes)
}

pub async fn generate_repo_car_from_user_blocks(
    repo_repo: &dyn tranquil_db_traits::RepoRepository,
    block_store: &AnyBlockStore,
    user_id: uuid::Uuid,
    _head_cid: &Cid,
) -> Result<Vec<u8>, RepoCarError> {
    use std::str::FromStr;

    let repo_root_cid_str: String = repo_repo
        .get_repo_root_cid_by_user_id(user_id)
        .await
        .context("Failed to fetch repo")?
        .ok_or_else(|| anyhow::anyhow!("Repository not found"))?
        .to_string();

    let actual_head_cid = Cid::from_str(&repo_root_cid_str).context("Invalid repo_root_cid")?;

    generate_repo_car(block_store, &actual_head_cid).await
}
