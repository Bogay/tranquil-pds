use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use crate::common::*;
use crate::mst_verify::{extract_event_blocks, inline_to_store, invert_ops_both_orders};
use cid::Cid;
use jacquard_common::smol_str::SmolStr;
use jacquard_repo::commit::Commit;
use jacquard_repo::mst::VerifiedWriteOp;
use jacquard_repo::storage::{BlockStore, MemoryBlockStore};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tranquil_db_traits::{RepoEventType, SequenceNumber, SequencedEvent};
use tranquil_types::Did;

async fn new_commit_data_cid(
    storage: &Arc<MemoryBlockStore>,
    commit_cid: &Cid,
) -> Result<Cid, String> {
    let commit_bytes = storage
        .get(commit_cid)
        .await
        .map_err(|e| format!("get commit: {e:?}"))?
        .ok_or_else(|| format!("CAR missing commit block {commit_cid}"))?;
    let commit = Commit::from_cbor(&commit_bytes).map_err(|e| format!("parse commit: {e:?}"))?;
    Ok(*commit.data())
}

fn ops_json(event: &SequencedEvent) -> Result<&Vec<Value>, String> {
    event
        .ops
        .as_ref()
        .and_then(|v| v.as_array())
        .ok_or_else(|| "event.ops not an array".into())
}

fn parse_op_to_verified(op: &Value) -> Result<VerifiedWriteOp, String> {
    let action = op["action"].as_str().ok_or("op.action missing")?;
    let path = op["path"].as_str().ok_or("op.path missing")?;
    let key = SmolStr::new(path);
    match action {
        "create" => {
            let cid_str = op["cid"].as_str().ok_or("create missing cid")?;
            let cid = Cid::from_str(cid_str).map_err(|e| format!("parse cid: {e:?}"))?;
            Ok(VerifiedWriteOp::Create { key, cid })
        }
        "update" => {
            let cid_str = op["cid"].as_str().ok_or("update missing cid")?;
            let cid = Cid::from_str(cid_str).map_err(|e| format!("parse cid: {e:?}"))?;
            let prev_str = op["prev"].as_str().ok_or("update missing prev")?;
            let prev = Cid::from_str(prev_str).map_err(|e| format!("parse prev: {e:?}"))?;
            Ok(VerifiedWriteOp::Update { key, cid, prev })
        }
        "delete" => {
            let prev_str = op["prev"].as_str().ok_or("delete missing prev")?;
            let prev = Cid::from_str(prev_str).map_err(|e| format!("parse prev: {e:?}"))?;
            Ok(VerifiedWriteOp::Delete { key, prev })
        }
        other => Err(format!("unknown op action: {other}")),
    }
}

async fn verify_inductive_inverse(event: &SequencedEvent) -> Result<(Cid, Cid), String> {
    let prev_data_cid = event
        .prev_data_cid
        .as_ref()
        .and_then(|c| c.to_cid())
        .ok_or_else(|| "event missing prev_data_cid".to_string())?;
    let commit_cid = event
        .commit_cid
        .as_ref()
        .and_then(|c| c.to_cid())
        .ok_or_else(|| "event missing commit_cid".to_string())?;

    let inline = extract_event_blocks(event)?;
    let storage = inline_to_store(inline);
    let new_data_cid = new_commit_data_cid(&storage, &commit_cid).await?;

    let parsed: Vec<VerifiedWriteOp> = ops_json(event)?
        .iter()
        .map(parse_op_to_verified)
        .collect::<Result<_, _>>()?;
    parsed.iter().try_for_each(|op| match op {
        VerifiedWriteOp::Create { cid, .. } | VerifiedWriteOp::Update { cid, .. } => inline
            .iter()
            .any(|b| b.cid_bytes == cid.to_bytes())
            .then_some(())
            .ok_or_else(|| format!("record CID {cid} missing from inline CAR blocks")),
        VerifiedWriteOp::Delete { .. } => Ok(()),
    })?;
    let computed_prev = invert_ops_both_orders(storage, new_data_cid, &parsed).await?;
    Ok((prev_data_cid, computed_prev))
}

fn report_failures(total: usize, failures: &[String], mode: &str) {
    assert!(
        failures.is_empty(),
        "{} of {total} {mode} commit events failed inductive verification:\n  - {}",
        failures.len(),
        failures.join("\n  - "),
    );
}

async fn apply_writes_batch(client: &reqwest::Client, token: &str, did: &str, writes: Vec<Value>) {
    let payload = json!({ "repo": did, "writes": writes });
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.applyWrites",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&payload)
        .send()
        .await
        .expect("applyWrites request failed");
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "applyWrites failed: {:?}",
        res.text().await
    );
}

async fn create_record(client: &reqwest::Client, token: &str, did: &str, col: &str, rkey: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    let res = client
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(token)
        .json(&json!({
            "repo": did,
            "collection": col,
            "rkey": rkey,
            "record": {
                "$type": col,
                "text": format!("post {rkey}"),
                "createdAt": now,
            }
        }))
        .send()
        .await
        .expect("createRecord request failed");
    assert_eq!(res.status(), StatusCode::OK, "createRecord failed");
}

const COLLECTION: &str = "app.bsky.feed.post";
fn rkey_for(prefix: &str, i: usize) -> String {
    format!("3k{prefix}{:08}", i)
}

async fn our_commit_events(did: &str) -> Vec<SequencedEvent> {
    let repos = get_test_repos().await;
    let typed_did = Did::new(did.to_string()).unwrap();
    repos
        .repo
        .flush_pending_sequences()
        .await
        .expect("flush_pending_sequences");
    let events = repos
        .repo
        .get_events_since_seq(SequenceNumber::ZERO, None)
        .await
        .expect("get_events_since_seq");
    events
        .into_iter()
        .filter(|e| e.did == typed_did && e.event_type == RepoEventType::Commit)
        .collect()
}

#[tokio::test]
async fn inductive_inverse_handles_same_rkey_in_batch() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;

    let now = chrono::Utc::now().to_rfc3339();
    let rkey = rkey_for("dup", 0);
    create_record(&client, &token, &did, COLLECTION, &rkey).await;

    let writes = vec![
        json!({
            "$type": "com.atproto.repo.applyWrites#update",
            "collection": COLLECTION,
            "rkey": rkey,
            "value": {
                "$type": COLLECTION,
                "text": "v1",
                "createdAt": now,
            }
        }),
        json!({
            "$type": "com.atproto.repo.applyWrites#update",
            "collection": COLLECTION,
            "rkey": rkey,
            "value": {
                "$type": COLLECTION,
                "text": "v2",
                "createdAt": now,
            }
        }),
    ];
    apply_writes_batch(&client, &token, &did, writes).await;

    let our = our_commit_events(&did).await;
    let dup_event = our
        .iter()
        .rfind(|e| {
            ops_json(e)
                .map(|arr| arr.len() == 1 && arr[0]["action"].as_str() == Some("update"))
                .unwrap_or(false)
        })
        .expect("should've updated collapsed commit event for same-rkey");
    let op_cid = Cid::from_str(ops_json(dup_event).unwrap()[0]["cid"].as_str().unwrap()).unwrap();
    assert!(
        extract_event_blocks(dup_event)
            .unwrap()
            .iter()
            .any(|b| b.cid_bytes == op_cid.to_bytes())
    );

    let (exp, got) = verify_inductive_inverse(dup_event)
        .await
        .expect("inverse verify should succeed for same-rkey batch");
    assert_eq!(
        exp, got,
        "inverse root mismatch for same-rkey batch: exp={exp} got={got}"
    );
}

#[tokio::test]
async fn prev_cid_chain_walks_to_genesis() {
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    for i in 0..8 {
        create_record(&client, &token, &did, COLLECTION, &rkey_for("cha", i)).await;
    }

    let our = our_commit_events(&did).await;
    assert!(our.len() >= 2);

    let last = our.last().unwrap();
    let mut current_prev: Option<Cid> = last.prev_cid.as_ref().and_then(|c| c.to_cid());
    let head_commit_cid = last
        .commit_cid
        .as_ref()
        .and_then(|c| c.to_cid())
        .expect("head commit_cid");

    let by_commit: BTreeMap<Cid, &SequencedEvent> = our
        .iter()
        .filter_map(|e| {
            e.commit_cid
                .as_ref()
                .and_then(|c| c.to_cid())
                .map(|c| (c, e))
        })
        .collect();

    let mut visited = 1;
    while let Some(prev) = current_prev {
        let e = by_commit
            .get(&prev)
            .unwrap_or_else(|| panic!("prev commit {prev} missing from event list"));
        visited += 1;
        current_prev = e.prev_cid.as_ref().and_then(|c| c.to_cid());
    }
    assert!(
        visited >= 2,
        "chain too short: visited={visited}, head_commit={head_commit_cid}"
    );
    assert_eq!(
        visited,
        our.len(),
        "chain did not reach genesis: walked {visited}, have {}",
        our.len()
    );
}

fn rkeys_at_layer(prefix: &str, target: usize, count: usize) -> Vec<String> {
    (0usize..)
        .map(|i| format!("3k{prefix}{i:06}"))
        .filter(|r| jacquard_repo::mst::util::layer_for_key(&format!("{COLLECTION}/{r}")) == target)
        .take(count)
        .collect()
}

#[tokio::test]
async fn relay_should_invert_mixed_apply_writes_in_either_order() {
    use futures::StreamExt as _;
    let client = client();
    let (token, did) = create_account_and_login(&client).await;
    let now = chrono::Utc::now().to_rfc3339();

    let a0 = &rkeys_at_layer("0a", 0, 1)[0];
    let mut l2 = rkeys_at_layer("1m", 2, 2);
    l2.sort();
    let (k1, k2) = (&l2[0], &l2[1]);
    let x0 = &rkeys_at_layer("9z", 0, 1)[0];
    let extra = &rkeys_at_layer("5e", 1, 1)[0];

    let op = |kind: &str, rkey: &str, text: Option<&str>| match text {
        Some(t) => json!({
            "$type": format!("com.atproto.repo.applyWrites#{kind}"),
            "collection": COLLECTION, "rkey": rkey,
            "value": { "$type": COLLECTION, "text": t, "createdAt": now }
        }),
        None => json!({
            "$type": "com.atproto.repo.applyWrites#delete",
            "collection": COLLECTION, "rkey": rkey
        }),
    };

    apply_writes_batch(
        &client,
        &token,
        &did,
        vec![
            op("create", a0, Some("a0")),
            op("create", k2, Some("k2")),
            op("create", x0, Some("x0")),
        ],
    )
    .await;
    apply_writes_batch(
        &client,
        &token,
        &did,
        vec![op("create", k1, Some("k1")), op("delete", k2, None)],
    )
    .await;
    apply_writes_batch(
        &client,
        &token,
        &did,
        vec![
            op("create", extra, Some("extra")),
            op("update", a0, Some("a0-v2")),
            op("delete", x0, None),
        ],
    )
    .await;

    let our = our_commit_events(&did).await;
    let non_genesis: Vec<_> = our
        .iter()
        .filter(|e| e.prev_data_cid.is_some() && ops_json(e).is_ok())
        .collect();
    assert!(non_genesis.len() >= 3);
    let failures: Vec<String> = futures::stream::iter(&non_genesis)
        .filter_map(|e| async move {
            match verify_inductive_inverse(e).await {
                Ok((exp, got)) if exp == got => None,
                Ok((exp, got)) => Some(format!("seq={}: exp={exp} got={got}", e.seq.as_i64())),
                Err(msg) => Some(format!("seq={}: {msg}", e.seq.as_i64())),
            }
        })
        .collect()
        .await;
    report_failures(non_genesis.len(), &failures, "mixed applyWrites");
}
