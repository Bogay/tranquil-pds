use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use cid::Cid;
use jacquard_repo::mst::{Mst, VerifiedWriteOp};
use jacquard_repo::storage::MemoryBlockStore;
use tranquil_db_traits::{EventBlockInline, EventBlocks, SequencedEvent};

pub async fn invert_ops_both_orders(
    storage: Arc<MemoryBlockStore>,
    new_data: Cid,
    ops: &[VerifiedWriteOp],
) -> Result<Cid, String> {
    use futures::TryStreamExt as _;
    let run = |order: Vec<VerifiedWriteOp>| {
        let storage = storage.clone();
        async move {
            let mst = futures::stream::iter(order.into_iter().map(Ok::<_, String>))
                .try_fold(
                    Mst::load(storage, new_data, None),
                    |mut mst, v| async move {
                        if !mst
                            .invert_op(v.clone())
                            .await
                            .map_err(|e| format!("invert {v:?}: {e:?}"))?
                        {
                            return Err(format!("op not invertible: {v:?}"));
                        }
                        Ok(mst)
                    },
                )
                .await?;
            mst.get_pointer()
                .await
                .map_err(|e| format!("get_pointer: {e:?}"))
        }
    };
    let rev = run(ops.iter().rev().cloned().collect()).await?;
    let fwd = run(ops.to_vec()).await?;
    if rev != fwd {
        return Err(format!(
            "forward/reverse inverse mismatch: fwd={fwd} rev={rev}"
        ));
    }
    Ok(rev)
}

pub fn extract_event_blocks(event: &SequencedEvent) -> Result<&[EventBlockInline], String> {
    match event.blocks.as_ref() {
        Some(EventBlocks::Inline(v)) => Ok(v.as_slice()),
        Some(EventBlocks::LegacyCids(_)) => Err("legacy cids, not inline".into()),
        None => Err("event missing blocks".into()),
    }
}

pub fn inline_to_store(inline: &[EventBlockInline]) -> Arc<MemoryBlockStore> {
    let map: BTreeMap<Cid, Bytes> = inline
        .iter()
        .map(|b| {
            let cid = Cid::read_bytes(b.cid_bytes.as_slice()).expect("valid cid bytes");
            (cid, Bytes::from(b.data.clone()))
        })
        .collect();
    Arc::new(MemoryBlockStore::new_from_blocks(map))
}
