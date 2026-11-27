use crate::helpers::*;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use jacquard_repo::storage::BlockStore;
use reqwest::StatusCode;
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tranquil_db_traits::USER_BLOCKS_COMPLETE_KEY;
use tranquil_pds::repo::{PostgresBlockStore, SweepCursor};
use tranquil_scheduled_tasks::collect_unreferenced_blocks;
use tranquil_startup::{reconcile_user_blocks, write_repo_user_blocks};
use tranquil_types::{Did, Tid};

const COLLECTION: &str = "app.bsky.feed.post";

fn long_ago() -> DateTime<Utc> {
    Utc::now() - Duration::days(1)
}

fn sweep_cutoff() -> DateTime<Utc> {
    Utc::now() - Duration::hours(1)
}

fn new_cid() -> cid::Cid {
    make_cid(uuid::Uuid::new_v4().as_bytes())
}

async fn block_store() -> &'static PostgresBlockStore {
    get_test_block_store()
        .await
        .as_postgres()
        .expect("postgres block store")
}

async fn new_user() -> (uuid::Uuid, Did, String) {
    let (did, jwt) = setup_new_user("block-gc").await;
    let did = Did::new(did).expect("valid DID");
    let user_id = user_id_of(get_test_repos().await, &did).await;
    (user_id, did, jwt)
}

async fn create_record(did: &Did, jwt: &str, rkey: &str) {
    let res = client()
        .post(format!(
            "{}/xrpc/com.atproto.repo.createRecord",
            base_url().await
        ))
        .bearer_auth(jwt)
        .json(&json!({
            "repo": did,
            "collection": COLLECTION,
            "rkey": rkey,
            "record": {
                "$type": COLLECTION,
                "text": rkey,
                "createdAt": Utc::now().to_rfc3339()
            }
        }))
        .send()
        .await
        .expect("send createRecord");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn delete_record(did: &Did, jwt: &str, rkey: &str) {
    let res = client()
        .post(format!(
            "{}/xrpc/com.atproto.repo.deleteRecord",
            base_url().await
        ))
        .bearer_auth(jwt)
        .json(&json!({
            "repo": did,
            "collection": COLLECTION,
            "rkey": rkey,
        }))
        .send()
        .await
        .expect("send deleteRecord");
    assert_eq!(res.status(), StatusCode::OK);
}

async fn seed_block(cid: &cid::Cid, created_at: DateTime<Utc>) {
    sqlx::query("INSERT INTO blocks (cid, data, created_at) VALUES ($1, $2, $3)")
        .bind(cid.to_bytes())
        .bind(b"block".as_slice())
        .bind(created_at)
        .execute(get_test_db_pool().await)
        .await
        .expect("seed block");
}

async fn block_created_at(cid: &cid::Cid) -> Option<DateTime<Utc>> {
    sqlx::query_scalar("SELECT created_at FROM blocks WHERE cid = $1")
        .bind(cid.to_bytes())
        .fetch_optional(get_test_db_pool().await)
        .await
        .expect("read block")
}

async fn backdate(cids: &[Vec<u8>]) {
    sqlx::query("UPDATE blocks SET created_at = $1 WHERE cid = ANY($2)")
        .bind(long_ago())
        .bind(cids)
        .execute(get_test_db_pool().await)
        .await
        .expect("backdate blocks");
}

async fn repo_blocks(user_id: uuid::Uuid) -> Vec<Vec<u8>> {
    get_test_repos()
        .await
        .repo
        .get_user_block_cids_since_rev(user_id, None)
        .await
        .expect("read user_blocks")
}

async fn sweep_all() {
    let store = block_store().await;
    let mut cursor = SweepCursor::default();
    loop {
        let page = store
            .sweep_unreferenced(sweep_cutoff(), &cursor, 1000)
            .await
            .expect("sweep");
        let Some(next) = page.next else { break };
        cursor = next;
    }
}

async fn run_gc_pass() -> u64 {
    collect_unreferenced_blocks(
        get_test_repos().await.infra.as_ref(),
        block_store().await,
        sweep_cutoff(),
        &CancellationToken::new(),
    )
    .await
    .expect("gc pass")
}

#[tokio::test]
async fn sweep_deletes_only_old_unused_blocks() {
    if is_store_backend() {
        return;
    }
    let (user_id, _, _) = new_user().await;
    let (used, unused_old, unused_young) = (new_cid(), new_cid(), new_cid());
    seed_block(&used, long_ago()).await;
    seed_block(&unused_old, long_ago()).await;
    seed_block(&unused_young, Utc::now()).await;
    sqlx::query("INSERT INTO user_blocks (user_id, block_cid, repo_rev) VALUES ($1, $2, $3)")
        .bind(user_id)
        .bind(used.to_bytes())
        .bind(Tid::earliest().as_str())
        .execute(get_test_db_pool().await)
        .await
        .expect("reference block");

    sweep_all().await;

    assert!(block_created_at(&used).await.is_some());
    assert!(block_created_at(&unused_old).await.is_none());
    assert!(block_created_at(&unused_young).await.is_some());
}

#[tokio::test]
async fn writing_an_existing_block_resets_its_age() {
    if is_store_backend() {
        return;
    }
    let cid = new_cid();
    seed_block(&cid, long_ago()).await;

    block_store()
        .await
        .put_many([(cid, Bytes::from_static(b"block"))])
        .await
        .expect("put_many");

    assert!(block_created_at(&cid).await.expect("block exists") > sweep_cutoff());
}

#[tokio::test]
async fn referencing_an_old_block_resets_its_age() {
    if is_store_backend() {
        return;
    }
    let (user_id, _, _) = new_user().await;
    let cid = new_cid();
    seed_block(&cid, long_ago()).await;

    get_test_repos()
        .await
        .repo
        .insert_user_blocks(user_id, &[cid.to_bytes()], &Tid::earliest())
        .await
        .expect("insert_user_blocks");

    assert!(block_created_at(&cid).await.expect("block exists") > sweep_cutoff());
}

#[tokio::test]
async fn referencing_a_missing_block_fails_and_writes_nothing() {
    if is_store_backend() {
        return;
    }
    let (user_id, _, _) = new_user().await;
    let missing = new_cid();

    let result = get_test_repos()
        .await
        .repo
        .insert_user_blocks(user_id, &[missing.to_bytes()], &Tid::earliest())
        .await;

    assert!(result.is_err());
    assert!(!repo_blocks(user_id).await.contains(&missing.to_bytes()));
}

#[tokio::test]
async fn gc_pass_waits_for_the_marker() {
    if is_store_backend() {
        return;
    }
    let infra = &get_test_repos().await.infra;
    let cid = new_cid();
    seed_block(&cid, long_ago()).await;

    infra
        .delete_server_config(USER_BLOCKS_COMPLETE_KEY)
        .await
        .expect("clear marker");
    run_gc_pass().await;
    assert!(block_created_at(&cid).await.is_some());

    infra
        .upsert_server_config(USER_BLOCKS_COMPLETE_KEY, "1")
        .await
        .expect("set marker");
    run_gc_pass().await;
    assert!(block_created_at(&cid).await.is_none());
}

#[tokio::test]
async fn reconcile_adds_a_missing_user_blocks_row() {
    if is_store_backend() {
        return;
    }
    let repos = get_test_repos().await;
    let (user_id, did, jwt) = new_user().await;
    create_record(&did, &jwt, "one").await;
    sqlx::query(
        "DELETE FROM user_blocks WHERE ctid IN (SELECT ctid FROM user_blocks WHERE user_id = $1 LIMIT 1)",
    )
    .bind(user_id)
    .execute(get_test_db_pool().await)
    .await
    .expect("drop one user_blocks row");

    let repo = repos
        .repo
        .get_repo(user_id)
        .await
        .expect("get_repo")
        .expect("repo");
    write_repo_user_blocks(
        repos.repo.as_ref(),
        get_test_block_store().await,
        user_id,
        &repo.repo_root_cid,
        repo.repo_rev,
    )
    .await
    .expect("write_repo_user_blocks");

    assert_user_blocks_matches_repo(user_id, "reconcile").await;
}

#[tokio::test]
async fn reconcile_leaves_the_marker_unset_when_a_block_is_unreadable() {
    if is_store_backend() {
        return;
    }
    let repos = get_test_repos().await;
    let (user_id, did, jwt) = new_user().await;
    create_record(&did, &jwt, "one").await;
    let needed = repo_blocks(user_id).await.remove(0);
    sqlx::query("DELETE FROM blocks WHERE cid = $1")
        .bind(needed)
        .execute(get_test_db_pool().await)
        .await
        .expect("delete a needed block");
    repos
        .infra
        .delete_server_config(USER_BLOCKS_COMPLETE_KEY)
        .await
        .expect("clear marker");

    let result = reconcile_user_blocks(
        repos.infra.as_ref(),
        repos.repo.as_ref(),
        get_test_block_store().await,
    )
    .await;

    assert!(result.is_err());
    let marker = repos
        .infra
        .get_server_config(USER_BLOCKS_COMPLETE_KEY)
        .await
        .expect("read marker");
    assert!(marker.is_none());
}

#[tokio::test]
async fn gc_keeps_a_live_repo_intact() {
    if is_store_backend() {
        return;
    }
    let (user_id, did, jwt) = new_user().await;
    create_record(&did, &jwt, "one").await;
    create_record(&did, &jwt, "two").await;
    let before = repo_blocks(user_id).await;
    create_record(&did, &jwt, "three").await;
    let with_three = repo_blocks(user_id).await;
    backdate(&before).await;
    backdate(&with_three).await;

    delete_record(&did, &jwt, "three").await;
    get_test_repos()
        .await
        .infra
        .upsert_server_config(USER_BLOCKS_COMPLETE_KEY, "1")
        .await
        .expect("set marker");
    let deleted = run_gc_pass().await;

    assert!(deleted > 0);
    assert_user_blocks_matches_repo(user_id, "gc pass").await;
}
