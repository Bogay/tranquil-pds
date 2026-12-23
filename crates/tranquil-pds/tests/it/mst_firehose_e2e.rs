use std::collections::BTreeMap;
use std::io::Cursor;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use crate::common::*;
use crate::firehose::{FirehoseConsumer, ParsedCommitFrame};
use bytes::Bytes;
use cid::Cid;
use iroh_car::CarReader;
use jacquard_common::smol_str::SmolStr;
use jacquard_repo::commit::Commit;
use jacquard_repo::mst::{Mst, VerifiedWriteOp};
use jacquard_repo::storage::{BlockStore, MemoryBlockStore};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tranquil_scopes::RepoAction;

async fn car_to_blocks(car_bytes: &[u8], expected_root: Cid) -> BTreeMap<Cid, Bytes> {
    let mut reader = CarReader::new(Cursor::new(car_bytes))
        .await
        .expect("parse CAR header");
    assert_eq!(
        reader.header().roots(),
        &[expected_root],
        "CAR must have a single root which is the same as the frame commit CID"
    );
    let mut blocks = BTreeMap::new();
    while let Ok(Some((cid, data))) = reader.next_block().await {
        blocks.insert(cid, Bytes::from(data));
    }
    blocks
}

fn op_to_verified(op: &crate::firehose::ParsedRepoOp) -> Result<VerifiedWriteOp, String> {
    let key = SmolStr::new(&op.path);
    match op.action {
        RepoAction::Create => {
            if op.prev.is_some() {
                return Err("create op mustn't have prev".into());
            }
            let cid = op.cid.ok_or("create op missing cid")?;
            Ok(VerifiedWriteOp::Create { key, cid })
        }
        RepoAction::Update => {
            let cid = op.cid.ok_or("update op missing cid")?;
            let prev = op.prev.ok_or("update op missing prev")?;
            Ok(VerifiedWriteOp::Update { key, cid, prev })
        }
        RepoAction::Delete => {
            if op.cid.is_some() {
                return Err("delete op must have null CID".into());
            }
            let prev = op.prev.ok_or("delete op missing prev")?;
            Ok(VerifiedWriteOp::Delete { key, prev })
        }
    }
}

async fn verify_frame_inverse(frame: &ParsedCommitFrame) -> Result<(), String> {
    let prev_data = frame
        .prev_data
        .ok_or_else(|| "frame missing prev_data (v1.1 required)".to_string())?;

    let blocks = car_to_blocks(&frame.blocks, frame.commit).await;
    let storage = Arc::new(MemoryBlockStore::new_from_blocks(blocks));

    let commit_bytes = storage
        .get(&frame.commit)
        .await
        .map_err(|e| format!("get commit: {e:?}"))?
        .ok_or_else(|| format!("CAR missing commit {}", frame.commit))?;
    let commit = Commit::from_cbor(&commit_bytes).map_err(|e| format!("parse commit: {e:?}"))?;
    let new_data = *commit.data();

    let parsed: Vec<VerifiedWriteOp> = frame
        .ops
        .iter()
        .map(op_to_verified)
        .collect::<Result<_, _>>()?;
    let computed_prev =
        crate::mst_verify::invert_ops_both_orders(storage, new_data, &parsed).await?;
    if computed_prev != prev_data {
        return Err(format!(
            "inverse root mismatch expected={prev_data} computed={computed_prev}"
        ));
    }
    Ok(())
}

async fn create_record(client: &reqwest::Client, token: &str, did: &str, rkey: &str, text: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({
            "repo": did,
            "collection": "app.bsky.feed.post",
            "rkey": rkey,
            "record": {
                "$type": "app.bsky.feed.post",
                "text": text,
                "createdAt": now,
            }
        }))
        .send()
        .await
        .expect("createRecord");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn put_record(client: &reqwest::Client, token: &str, did: &str, rkey: &str, text: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.putRecord",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({
            "repo": did,
            "collection": "app.bsky.feed.post",
            "rkey": rkey,
            "record": {
                "$type": "app.bsky.feed.post",
                "text": text,
                "createdAt": now,
            }
        }))
        .send()
        .await
        .expect("putRecord");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn delete_record(client: &reqwest::Client, token: &str, did: &str, rkey: &str) {
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.deleteRecord",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({
            "repo": did,
            "collection": "app.bsky.feed.post",
            "rkey": rkey,
        }))
        .send()
        .await
        .expect("deleteRecord");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn apply_writes_batch(client: &reqwest::Client, token: &str, did: &str, writes: Vec<Value>) {
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.applyWrites",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({ "repo": did, "writes": writes }))
        .send()
        .await
        .expect("applyWrites");
    assert_eq!(res.status(), StatusCode::OK);
}

fn rkey_for(i: usize) -> String {
    format!("3ke2e{:08}", i)
}

#[tokio::test]
async fn relay_should_invert_all_websocket_firehose_frames() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;

    let repos = get_test_repos().await;
    let cursor = flushed_max_seq(repos).await.as_i64();
    let consumer = FirehoseConsumer::connect_with_cursor(app_port(), cursor).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let now = chrono::Utc::now().to_rfc3339();
    let seed: Vec<Value> = (0..120)
        .map(|i| {
            json!({
                "$type": "com.atproto.repo.applyWrites#create",
                "collection": "app.bsky.feed.post",
                "rkey": rkey_for(i),
                "value": {
                    "$type": "app.bsky.feed.post",
                    "text": format!("e2e {i}"),
                    "createdAt": now,
                }
            })
        })
        .collect();
    for chunk in seed.chunks(40) {
        apply_writes_batch(&client, &token, &did, chunk.to_vec()).await;
    }
    for i in (0..120).step_by(6) {
        put_record(&client, &token, &did, &rkey_for(i), &format!("upd {i}")).await;
    }
    for i in (2..120).step_by(11) {
        delete_record(&client, &token, &did, &rkey_for(i)).await;
    }
    create_record(&client, &token, &did, "3ke2efinal001", "final").await;

    let target_commits = 3 + 20 + 11 + 1;
    let frames = consumer
        .wait_for_commits(&did, target_commits, Duration::from_secs(90))
        .await;
    assert!(
        frames.len() >= target_commits,
        "expected {} commit frames, got {}",
        target_commits,
        frames.len()
    );

    use futures::StreamExt as _;
    let inverse_failures: Vec<String> = futures::stream::iter(&frames)
        .filter_map(|frame| async move {
            if frame.prev_data.is_none() || frame.ops.is_empty() {
                return None;
            }
            verify_frame_inverse(frame)
                .await
                .err()
                .map(|msg| format!("seq={}: {msg}", frame.seq))
        })
        .collect()
        .await;
    assert!(
        inverse_failures.is_empty(),
        "inverse verification failures:\n  - {}",
        inverse_failures.join("\n  - ")
    );
    futures::stream::iter(frames.windows(2))
        .for_each(|w| async move {
            let blocks = car_to_blocks(&w[1].blocks, w[1].commit).await;
            assert!(!blocks.contains_key(&w[0].commit));
        })
        .await;
}

#[tokio::test]
async fn websocket_firehose_resumption_from_cursor_yields_valid_frames() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let repos = get_test_repos().await;

    for i in 0..5 {
        create_record(&client, &token, &did, &rkey_for(i), "pre").await;
    }

    let resume_cursor = flushed_max_seq(repos).await.as_i64();

    for i in 5..12 {
        create_record(&client, &token, &did, &rkey_for(i), "post").await;
    }

    let consumer = FirehoseConsumer::connect_with_cursor(app_port(), resume_cursor).await;
    let frames = consumer
        .wait_for_commits(&did, 7, Duration::from_secs(20))
        .await;
    assert!(
        frames.len() >= 7,
        "expected 7+ frames after cursor resume, got {}",
        frames.len()
    );

    for frame in &frames {
        if frame.prev_data.is_none() || frame.ops.is_empty() {
            continue;
        }
        verify_frame_inverse(frame)
            .await
            .unwrap_or_else(|e| panic!("resumed frame seq={} invalid: {e}", frame.seq));
    }
}

#[tokio::test]
async fn websocket_firehose_rebuild_new_mst_from_car_matches_commit_data() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let repos = get_test_repos().await;
    let cursor = flushed_max_seq(repos).await.as_i64();
    let consumer = FirehoseConsumer::connect_with_cursor(app_port(), cursor).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let now = chrono::Utc::now().to_rfc3339();
    let writes: Vec<Value> = (0..30)
        .map(|i| {
            json!({
                "$type": "com.atproto.repo.applyWrites#create",
                "collection": "app.bsky.feed.post",
                "rkey": rkey_for(i),
                "value": {
                    "$type": "app.bsky.feed.post",
                    "text": format!("rb {i}"),
                    "createdAt": now,
                }
            })
        })
        .collect();
    apply_writes_batch(&client, &token, &did, writes).await;

    let frames = consumer
        .wait_for_commits(&did, 1, Duration::from_secs(10))
        .await;
    let last = frames.last().expect("frame");

    let blocks = car_to_blocks(&last.blocks, last.commit).await;
    let storage = Arc::new(MemoryBlockStore::new_from_blocks(blocks));
    let commit_bytes = storage
        .get(&last.commit)
        .await
        .unwrap()
        .expect("commit block");
    let commit = Commit::from_cbor(&commit_bytes).unwrap();

    let new_root_cid = *commit.data();
    let mst = Mst::load(storage, new_root_cid, None);
    let rehydrated_cid = mst.get_pointer().await.expect("rebuild mst");
    assert_eq!(
        rehydrated_cid, new_root_cid,
        "MST loaded from CAR must yield same root as commit.data()"
    );

    for op in &last.ops {
        if op.action == RepoAction::Create {
            let expected_cid = op.cid.unwrap();
            let got = mst
                .get(&op.path)
                .await
                .expect("mst.get")
                .unwrap_or_else(|| panic!("key {} missing from rebuilt tree", op.path));
            assert_eq!(got, expected_cid, "record CID mismatch for {}", op.path);
            let _ = Cid::from_str(&expected_cid.to_string()).unwrap();
        }
    }
}
