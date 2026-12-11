use std::sync::Arc;
use tranquil_db::{EncryptedKemKey, Repositories};
use tranquil_db_traits::{
    Backlink, BacklinkPath, BlobStorageFuture, CommsChannel, CommsMessageType, OutboundMessage,
    RECORD_BLOB_REFS_COMPLETE_KEY,
};
use tranquil_pds::repo_write_lock::BlobLocks;
use tranquil_scheduled_tasks::collect_unreferenced_blobs;
use tranquil_storage::{BlobStorage, FilesystemBlobStorage};
use tranquil_types::{AtUri, CidLink, Did, Handle, Nsid, Recipient, Rkey, Tid};
use uuid::Uuid;

async fn create_store_repos() -> Arc<Repositories> {
    let temp_dir = std::env::temp_dir().join(format!("tranquil-parity-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).expect("failed to create parity temp dir");

    let metastore_dir = temp_dir.join("metastore");
    let segments_dir = temp_dir.join("eventlog/segments");
    let bs_data = temp_dir.join("blockstore/data");
    let bs_index = temp_dir.join("blockstore/index");
    std::fs::create_dir_all(&metastore_dir).unwrap();
    std::fs::create_dir_all(&segments_dir).unwrap();
    std::fs::create_dir_all(&bs_data).unwrap();
    std::fs::create_dir_all(&bs_index).unwrap();

    use tranquil_store::RealIO;
    use tranquil_store::blockstore::{BlockStoreConfig, TranquilBlockStore};
    use tranquil_store::eventlog::{EventLog, EventLogBridge, EventLogConfig};
    use tranquil_store::metastore::client::MetastoreClient;
    use tranquil_store::metastore::handler::HandlerPool;
    use tranquil_store::metastore::partitions::Partition;
    use tranquil_store::metastore::{Metastore, MetastoreConfig};

    let metastore =
        Metastore::open(&metastore_dir, MetastoreConfig::default()).expect("metastore open");

    let blockstore = TranquilBlockStore::open(BlockStoreConfig {
        data_dir: bs_data,
        index_dir: bs_index,
        max_file_size: tranquil_store::blockstore::DEFAULT_MAX_FILE_SIZE,
        group_commit: Default::default(),
        shard_count: 1,
    })
    .expect("blockstore open");

    let event_log = Arc::new(
        EventLog::open(
            EventLogConfig {
                segments_dir,
                ..EventLogConfig::default()
            },
            RealIO::new(),
        )
        .expect("eventlog open"),
    );

    let bridge = Arc::new(EventLogBridge::new(Arc::clone(&event_log)));
    let indexes = metastore.partition(Partition::Indexes).clone();
    let event_ops = metastore.event_ops(Arc::clone(&bridge));
    event_ops
        .recover_metastore_mutations(&indexes)
        .expect("metastore mutation recovery failed");

    let notifier = bridge.notifier();

    let pool = Arc::new(HandlerPool::spawn::<RealIO>(
        metastore,
        bridge,
        Some(blockstore),
        Some(2),
    ));

    let client = MetastoreClient::<RealIO>::new(pool, Arc::clone(&event_log));

    Arc::new(Repositories {
        pool: None,
        repo: Arc::new(client.clone()),
        backlink: Arc::new(client.clone()),
        blob: Arc::new(client.clone()),
        user: Arc::new(client.clone()),
        session: Arc::new(client.clone()),
        oauth: Arc::new(client.clone()),
        infra: Arc::new(client.clone()),
        delegation: Arc::new(client.clone()),
        sso: Arc::new(client),
        event_notifier: Arc::new(notifier),
    })
}

async fn create_pg_repos() -> Arc<Repositories> {
    let db_url = crate::common::get_db_connection_string().await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(5)
        .connect(&db_url)
        .await
        .expect("failed to connect for parity test");
    Arc::new(tranquil_db::postgres_repositories(pool))
}

struct ParityFixture {
    pg: Arc<Repositories>,
    store: Arc<Repositories>,
}

impl ParityFixture {
    async fn new() -> Self {
        Self {
            pg: create_pg_repos().await,
            store: create_store_repos().await,
        }
    }
}

fn test_did(suffix: &str) -> Did {
    Did::new(format!("did:plc:parity{suffix}")).unwrap()
}

fn test_handle(suffix: &str) -> Handle {
    Handle::new(format!("parity-{suffix}.test")).unwrap()
}

fn test_cid(seed: u8) -> CidLink {
    CidLink::from_cid(&crate::helpers::make_cid(&[seed]))
}

fn test_nsid(name: &str) -> Nsid {
    Nsid::new(format!("app.bsky.feed.{name}")).unwrap()
}

fn test_rkey(s: &str) -> Rkey {
    Rkey::new(s).unwrap()
}

fn test_at_uri(did: &Did, collection: &Nsid, rkey: &Rkey) -> AtUri {
    AtUri::new(format!(
        "at://{}/{}/{}",
        did.as_str(),
        collection.as_str(),
        rkey.as_str()
    ))
    .unwrap()
}

async fn seed_user(repos: &Repositories, did: &Did, handle: &Handle) -> Uuid {
    let commit_cid = CidLink::from_cid(&crate::helpers::make_cid(did.as_str().as_bytes()));
    let input = tranquil_db_traits::CreatePasswordAccountInput {
        handle: handle.clone(),
        email: None,
        did: did.clone(),
        password_hash: Some(tranquil_types::PasswordHash::new("parity-test-hash")),
        preferred_comms_channel: CommsChannel::Email,
        discord_username: None,
        telegram_username: None,
        signal_username: None,
        deactivated_at: None,
        inbound_migration: false,
        encrypted_key_bytes: vec![0u8; 32],
        encryption_version: 0,
        reserved_key_id: None,
        reserved_kem_key: None,
        commit_cid,
        repo_rev: Tid::new("3k2aaaaaaaaaa").expect("valid TID"),
        genesis_block_cids: vec![],
        invite_code: None,
        birthdate_pref: None,
        kem_key: None,
    };
    repos
        .user
        .create_password_account(&input)
        .await
        .unwrap()
        .user_id
}

async fn seed_passkey_user(repos: &Repositories, did: &Did, handle: &Handle) -> Uuid {
    let commit_cid = CidLink::from_cid(&crate::helpers::make_cid(did.as_str().as_bytes()));
    let key_bytes = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
    let encryption_version: i32 = 1;
    let kem_key = EncryptedKemKey {
        key_bytes,
        encryption_version,
    };
    let setup_expires_at = chrono::Utc::now() + chrono::Duration::hours(24);
    let input = tranquil_db_traits::CreatePasskeyAccountInput {
        handle: handle.clone(),
        email: "email@example.com".to_owned(),
        did: did.clone(),
        preferred_comms_channel: CommsChannel::Email,
        discord_username: None,
        telegram_username: None,
        signal_username: None,
        deactivated_at: None,
        encrypted_key_bytes: vec![0u8; 32],
        encryption_version: 0,
        reserved_key_id: None,
        reserved_kem_key: None,
        commit_cid,
        repo_rev: Tid::new("3k2aaaaaaaaaa").expect("valid TID"),
        genesis_block_cids: vec![],
        invite_code: None,
        birthdate_pref: None,
        kem_key,
        setup_token_hash: tranquil_types::PasswordHash::new("parity-test-hash"),
        setup_expires_at,
    };
    repos
        .user
        .create_passkey_account(&input)
        .await
        .unwrap()
        .user_id
}

async fn seed_repos(f: &ParityFixture, did: &Did, handle: &Handle) -> (Uuid, Uuid) {
    let pg_uid = seed_user(&f.pg, did, handle).await;
    let store_uid = seed_user(&f.store, did, handle).await;
    (pg_uid, store_uid)
}

async fn seed_records(
    repos: &Repositories,
    repo_id: Uuid,
    collection: &Nsid,
    records: &[(Rkey, CidLink)],
) {
    let collections: Vec<Nsid> = records.iter().map(|_| collection.clone()).collect();
    let rkeys: Vec<Rkey> = records.iter().map(|(r, _)| r.clone()).collect();
    let cids: Vec<CidLink> = records.iter().map(|(_, c)| c.clone()).collect();
    repos
        .repo
        .upsert_records(
            repo_id,
            &collections,
            &rkeys,
            &cids,
            &Tid::new("3k2aaaaaaaaab").expect("valid TID"),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn parity_server_config() {
    let f = ParityFixture::new().await;

    f.pg.infra
        .upsert_server_config("parity_key", "parity_value")
        .await
        .unwrap();
    f.store
        .infra
        .upsert_server_config("parity_key", "parity_value")
        .await
        .unwrap();

    let pg_val = f.pg.infra.get_server_config("parity_key").await.unwrap();
    let store_val = f.store.infra.get_server_config("parity_key").await.unwrap();
    assert_eq!(pg_val, store_val);

    f.pg.infra.delete_server_config("parity_key").await.unwrap();
    f.store
        .infra
        .delete_server_config("parity_key")
        .await
        .unwrap();

    let pg_gone = f.pg.infra.get_server_config("parity_key").await.unwrap();
    let store_gone = f.store.infra.get_server_config("parity_key").await.unwrap();
    assert_eq!(pg_gone, None);
    assert_eq!(store_gone, None);
}

#[tokio::test]
async fn parity_health_check() {
    let f = ParityFixture::new().await;

    let pg_health = f.pg.infra.health_check().await.unwrap();
    let store_health = f.store.infra.health_check().await.unwrap();
    assert!(pg_health);
    assert!(store_health);
}

#[tokio::test]
async fn parity_rkey_sort_order() {
    let f = ParityFixture::new().await;
    let did = test_did("rkey");
    let handle = test_handle("rkey");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let records: Vec<(Rkey, CidLink)> = (0u8..10)
        .map(|i| {
            let rkey = test_rkey(&format!("3l{i}aaaaaaaa{i}"));
            let cid = test_cid(i + 1);
            (rkey, cid)
        })
        .collect();

    seed_records(&f.pg, pg_uid, &collection, &records).await;
    seed_records(&f.store, store_uid, &collection, &records).await;

    let pg_fwd =
        f.pg.repo
            .list_records(pg_uid, &collection, None, 100, false, None, None)
            .await
            .unwrap();
    let store_fwd = f
        .store
        .repo
        .list_records(store_uid, &collection, None, 100, false, None, None)
        .await
        .unwrap();

    let pg_rkeys: Vec<&str> = pg_fwd.iter().map(|r| r.rkey.as_str()).collect();
    let store_rkeys: Vec<&str> = store_fwd.iter().map(|r| r.rkey.as_str()).collect();
    assert_eq!(pg_rkeys, store_rkeys, "forward rkey order mismatch");

    let pg_rev =
        f.pg.repo
            .list_records(pg_uid, &collection, None, 100, true, None, None)
            .await
            .unwrap();
    let store_rev = f
        .store
        .repo
        .list_records(store_uid, &collection, None, 100, true, None, None)
        .await
        .unwrap();

    let pg_rkeys_rev: Vec<&str> = pg_rev.iter().map(|r| r.rkey.as_str()).collect();
    let store_rkeys_rev: Vec<&str> = store_rev.iter().map(|r| r.rkey.as_str()).collect();
    assert_eq!(pg_rkeys_rev, store_rkeys_rev, "reverse rkey order mismatch");

    let pg_cids: Vec<&str> = pg_fwd.iter().map(|r| r.record_cid.as_str()).collect();
    let store_cids: Vec<&str> = store_fwd.iter().map(|r| r.record_cid.as_str()).collect();
    assert_eq!(pg_cids, store_cids, "cid mapping mismatch");
}

#[tokio::test]
async fn parity_cursor_pagination() {
    let f = ParityFixture::new().await;
    let did = test_did("cursor");
    let handle = test_handle("cursor");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let records: Vec<(Rkey, CidLink)> = (0u8..20)
        .map(|i| {
            let rkey = test_rkey(&format!("3l{:02}aaaaaaaaa", i));
            let cid = test_cid(i + 1);
            (rkey, cid)
        })
        .collect();

    seed_records(&f.pg, pg_uid, &collection, &records).await;
    seed_records(&f.store, store_uid, &collection, &records).await;

    let mut pg_all = Vec::new();
    let mut store_all = Vec::new();
    let mut pg_cursor: Option<Rkey> = None;
    let mut store_cursor: Option<Rkey> = None;
    let limit = 5i64;
    let mut pages = 0;

    loop {
        let pg_page =
            f.pg.repo
                .list_records(
                    pg_uid,
                    &collection,
                    pg_cursor.as_ref(),
                    limit,
                    false,
                    None,
                    None,
                )
                .await
                .unwrap();
        let store_page = f
            .store
            .repo
            .list_records(
                store_uid,
                &collection,
                store_cursor.as_ref(),
                limit,
                false,
                None,
                None,
            )
            .await
            .unwrap();

        assert_eq!(
            pg_page.len(),
            store_page.len(),
            "page size mismatch at page {pages}"
        );

        let pg_rkeys: Vec<&str> = pg_page.iter().map(|r| r.rkey.as_str()).collect();
        let store_rkeys: Vec<&str> = store_page.iter().map(|r| r.rkey.as_str()).collect();
        assert_eq!(
            pg_rkeys, store_rkeys,
            "page content mismatch at page {pages}"
        );

        pg_all.extend(pg_page.iter().map(|r| r.rkey.clone()));
        store_all.extend(store_page.iter().map(|r| r.rkey.clone()));

        if pg_page.len() < limit as usize {
            break;
        }

        pg_cursor = pg_page.last().map(|r| r.rkey.clone());
        store_cursor = store_page.last().map(|r| r.rkey.clone());
        pages += 1;
    }

    assert_eq!(pg_all.len(), 20);
    assert_eq!(store_all.len(), 20);
}

#[tokio::test]
async fn parity_cursor_pagination_reverse() {
    let f = ParityFixture::new().await;
    let did = test_did("currev");
    let handle = test_handle("currev");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let records: Vec<(Rkey, CidLink)> = (0u8..15)
        .map(|i| {
            let rkey = test_rkey(&format!("3l{:02}aaaaaaaaa", i));
            let cid = test_cid(i + 1);
            (rkey, cid)
        })
        .collect();

    seed_records(&f.pg, pg_uid, &collection, &records).await;
    seed_records(&f.store, store_uid, &collection, &records).await;

    let mut pg_all = Vec::new();
    let mut store_all = Vec::new();
    let mut pg_cursor: Option<Rkey> = None;
    let mut store_cursor: Option<Rkey> = None;
    let limit = 4i64;

    loop {
        let pg_page =
            f.pg.repo
                .list_records(
                    pg_uid,
                    &collection,
                    pg_cursor.as_ref(),
                    limit,
                    true,
                    None,
                    None,
                )
                .await
                .unwrap();
        let store_page = f
            .store
            .repo
            .list_records(
                store_uid,
                &collection,
                store_cursor.as_ref(),
                limit,
                true,
                None,
                None,
            )
            .await
            .unwrap();

        let pg_rkeys: Vec<&str> = pg_page.iter().map(|r| r.rkey.as_str()).collect();
        let store_rkeys: Vec<&str> = store_page.iter().map(|r| r.rkey.as_str()).collect();
        assert_eq!(pg_rkeys, store_rkeys, "reverse page mismatch");

        pg_all.extend(pg_page.iter().map(|r| r.rkey.clone()));
        store_all.extend(store_page.iter().map(|r| r.rkey.clone()));

        if pg_page.len() < limit as usize {
            break;
        }

        pg_cursor = pg_page.last().map(|r| r.rkey.clone());
        store_cursor = store_page.last().map(|r| r.rkey.clone());
    }

    assert_eq!(pg_all.len(), 15);
    assert_eq!(store_all.len(), 15);
}

#[tokio::test]
async fn parity_rkey_range_query() {
    let f = ParityFixture::new().await;
    let did = test_did("range");
    let handle = test_handle("range");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let records: Vec<(Rkey, CidLink)> = (0u8..10)
        .map(|i| {
            let rkey = test_rkey(&format!("3l{:02}aaaaaaaaa", i));
            let cid = test_cid(i + 1);
            (rkey, cid)
        })
        .collect();

    seed_records(&f.pg, pg_uid, &collection, &records).await;
    seed_records(&f.store, store_uid, &collection, &records).await;

    let start = test_rkey("3l03aaaaaaaaa");
    let end = test_rkey("3l07aaaaaaaaa");

    let pg_range =
        f.pg.repo
            .list_records(
                pg_uid,
                &collection,
                None,
                100,
                false,
                Some(&start),
                Some(&end),
            )
            .await
            .unwrap();
    let store_range = f
        .store
        .repo
        .list_records(
            store_uid,
            &collection,
            None,
            100,
            false,
            Some(&start),
            Some(&end),
        )
        .await
        .unwrap();

    let pg_rkeys: Vec<&str> = pg_range.iter().map(|r| r.rkey.as_str()).collect();
    let store_rkeys: Vec<&str> = store_range.iter().map(|r| r.rkey.as_str()).collect();
    assert_eq!(pg_rkeys, store_rkeys, "range query mismatch");
}

#[tokio::test]
async fn parity_collection_listing() {
    let f = ParityFixture::new().await;
    let did = test_did("colls");
    let handle = test_handle("colls");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let post_ns = test_nsid("post");
    let like_ns = Nsid::new("app.bsky.feed.like").unwrap();
    let repost_ns = Nsid::new("app.bsky.feed.repost").unwrap();
    let follow_ns = Nsid::new("app.bsky.graph.follow").unwrap();

    let post_records = vec![
        (test_rkey("3laaaaaaaaa01"), test_cid(1)),
        (test_rkey("3laaaaaaaaa05"), test_cid(5)),
        (test_rkey("3laaaaaaaaa06"), test_cid(6)),
    ];
    let like_records = vec![(test_rkey("3laaaaaaaaa02"), test_cid(2))];
    let repost_records = vec![(test_rkey("3laaaaaaaaa03"), test_cid(3))];
    let follow_records = vec![(test_rkey("3laaaaaaaaa04"), test_cid(4))];

    seed_records(&f.pg, pg_uid, &post_ns, &post_records).await;
    seed_records(&f.pg, pg_uid, &like_ns, &like_records).await;
    seed_records(&f.pg, pg_uid, &repost_ns, &repost_records).await;
    seed_records(&f.pg, pg_uid, &follow_ns, &follow_records).await;

    seed_records(&f.store, store_uid, &post_ns, &post_records).await;
    seed_records(&f.store, store_uid, &like_ns, &like_records).await;
    seed_records(&f.store, store_uid, &repost_ns, &repost_records).await;
    seed_records(&f.store, store_uid, &follow_ns, &follow_records).await;

    let mut pg_colls: Vec<String> =
        f.pg.repo
            .list_collections(pg_uid)
            .await
            .unwrap()
            .into_iter()
            .map(|n| n.as_str().to_owned())
            .collect();
    pg_colls.sort();

    let mut store_colls: Vec<String> = f
        .store
        .repo
        .list_collections(store_uid)
        .await
        .unwrap()
        .into_iter()
        .map(|n| n.as_str().to_owned())
        .collect();
    store_colls.sort();

    assert_eq!(pg_colls, store_colls, "collection listing mismatch");
    assert_eq!(pg_colls.len(), 4);

    let pg_count = f.pg.repo.count_records(pg_uid).await.unwrap();
    let store_count = f.store.repo.count_records(store_uid).await.unwrap();
    assert_eq!(pg_count, store_count, "record count mismatch");
    assert_eq!(pg_count, 6);
}

#[tokio::test]
async fn parity_record_get_and_delete() {
    let f = ParityFixture::new().await;
    let did = test_did("getdel");
    let handle = test_handle("getdel");
    let collection = test_nsid("post");
    let rkey = test_rkey("3laaaaaaaaa01");
    let cid = test_cid(1);

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    seed_records(&f.pg, pg_uid, &collection, &[(rkey.clone(), cid.clone())]).await;
    seed_records(
        &f.store,
        store_uid,
        &collection,
        &[(rkey.clone(), cid.clone())],
    )
    .await;

    let pg_cid =
        f.pg.repo
            .get_record_cid(pg_uid, &collection, &rkey)
            .await
            .unwrap();
    let store_cid = f
        .store
        .repo
        .get_record_cid(store_uid, &collection, &rkey)
        .await
        .unwrap();
    assert_eq!(pg_cid, store_cid, "get_record_cid mismatch");
    assert!(pg_cid.is_some());

    f.pg.repo
        .delete_records(
            pg_uid,
            std::slice::from_ref(&collection),
            std::slice::from_ref(&rkey),
        )
        .await
        .unwrap();
    f.store
        .repo
        .delete_records(
            store_uid,
            std::slice::from_ref(&collection),
            std::slice::from_ref(&rkey),
        )
        .await
        .unwrap();

    let pg_gone =
        f.pg.repo
            .get_record_cid(pg_uid, &collection, &rkey)
            .await
            .unwrap();
    let store_gone = f
        .store
        .repo
        .get_record_cid(store_uid, &collection, &rkey)
        .await
        .unwrap();
    assert_eq!(pg_gone, None);
    assert_eq!(store_gone, None);
}

#[tokio::test]
async fn parity_backlink_queries() {
    let f = ParityFixture::new().await;
    let did = test_did("blink");
    let handle = test_handle("blink");
    let like_ns = Nsid::new("app.bsky.feed.like").unwrap();
    let target_did = test_did("target");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let rkey1 = test_rkey("3laaaaaaaaa01");
    let rkey2 = test_rkey("3laaaaaaaaa02");
    let uri1 = test_at_uri(&did, &like_ns, &rkey1);
    let uri2 = test_at_uri(&did, &like_ns, &rkey2);
    let target_uri = format!(
        "at://{}/app.bsky.feed.post/3laaaaaaaaa99",
        target_did.as_str()
    );

    let backlinks = vec![
        Backlink {
            uri: uri1.clone(),
            path: BacklinkPath::Subject,
            link_to: target_uri.clone(),
        },
        Backlink {
            uri: uri2.clone(),
            path: BacklinkPath::Subject,
            link_to: target_uri.clone(),
        },
    ];

    f.pg.backlink
        .add_backlinks(pg_uid, &backlinks)
        .await
        .unwrap();
    f.store
        .backlink
        .add_backlinks(store_uid, &backlinks)
        .await
        .unwrap();

    let conflict_backlink = Backlink {
        uri: uri1.clone(),
        path: BacklinkPath::Subject,
        link_to: target_uri.clone(),
    };

    let pg_conflicts =
        f.pg.backlink
            .get_backlink_conflicts(pg_uid, &like_ns, std::slice::from_ref(&conflict_backlink))
            .await
            .unwrap();
    let store_conflicts = f
        .store
        .backlink
        .get_backlink_conflicts(store_uid, &like_ns, &[conflict_backlink])
        .await
        .unwrap();

    assert_eq!(
        pg_conflicts.len(),
        store_conflicts.len(),
        "backlink conflict count mismatch"
    );

    f.pg.backlink.remove_backlinks_by_uri(&uri1).await.unwrap();
    f.store
        .backlink
        .remove_backlinks_by_uri(&uri1)
        .await
        .unwrap();

    let post_removal = Backlink {
        uri: uri1.clone(),
        path: BacklinkPath::Subject,
        link_to: target_uri.clone(),
    };

    let pg_after =
        f.pg.backlink
            .get_backlink_conflicts(pg_uid, &like_ns, std::slice::from_ref(&post_removal))
            .await
            .unwrap();
    let store_after = f
        .store
        .backlink
        .get_backlink_conflicts(store_uid, &like_ns, &[post_removal])
        .await
        .unwrap();

    assert_eq!(
        pg_after.len(),
        store_after.len(),
        "backlink conflicts after removal mismatch"
    );
}

#[tokio::test]
async fn parity_backlink_remove_by_repo() {
    let f = ParityFixture::new().await;
    let did = test_did("blrep");
    let handle = test_handle("blrep");
    let like_ns = Nsid::new("app.bsky.feed.like").unwrap();

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let rkey = test_rkey("3laaaaaaaaa01");
    let uri = test_at_uri(&did, &like_ns, &rkey);
    let backlinks = vec![Backlink {
        uri: uri.clone(),
        path: BacklinkPath::Subject,
        link_to: "at://did:plc:sometarget/app.bsky.feed.post/abc".to_owned(),
    }];

    f.pg.backlink
        .add_backlinks(pg_uid, &backlinks)
        .await
        .unwrap();
    f.store
        .backlink
        .add_backlinks(store_uid, &backlinks)
        .await
        .unwrap();

    f.pg.backlink
        .remove_backlinks_by_repo(pg_uid)
        .await
        .unwrap();
    f.store
        .backlink
        .remove_backlinks_by_repo(store_uid)
        .await
        .unwrap();

    let probe = Backlink {
        uri,
        path: BacklinkPath::Subject,
        link_to: "at://did:plc:sometarget/app.bsky.feed.post/abc".to_owned(),
    };
    let pg_after =
        f.pg.backlink
            .get_backlink_conflicts(pg_uid, &like_ns, std::slice::from_ref(&probe))
            .await
            .unwrap();
    let store_after = f
        .store
        .backlink
        .get_backlink_conflicts(store_uid, &like_ns, &[probe])
        .await
        .unwrap();
    assert_eq!(pg_after.len(), 0);
    assert_eq!(store_after.len(), 0);
}

async fn store_blob(repos: &Repositories, cid: &CidLink, mime: &str, size: i64, key: &str) {
    repos
        .blob
        .upsert_blob(cid, mime, size, key, Box::pin(async { Ok(()) }))
        .await
        .unwrap();
}

async fn reference_blobs(repos: &Repositories, uid: Uuid, did: &Did, cids: &[CidLink]) {
    let refs: Vec<(AtUri, CidLink)> = cids
        .iter()
        .enumerate()
        .map(|(i, cid)| {
            let rkey = test_rkey(&format!("3kblob{i}"));
            (test_at_uri(did, &test_nsid("post"), &rkey), cid.clone())
        })
        .collect();
    repos.repo.replace_record_blobs(uid, &refs).await.unwrap();
}

#[tokio::test]
async fn parity_blob_metadata() {
    let f = ParityFixture::new().await;
    let did = test_did("blob");
    let (pg_uid, store_uid) = seed_repos(&f, &did, &test_handle("blob")).await;

    let blobs = [
        (test_cid(101), "image/png", 1024i64, "blobs/a.png"),
        (test_cid(102), "image/jpeg", 2048, "blobs/b.jpg"),
        (test_cid(103), "application/pdf", 4096, "blobs/c.pdf"),
    ];
    for (cid, mime, size, key) in &blobs {
        store_blob(&f.pg, cid, mime, *size, key).await;
        store_blob(&f.store, cid, mime, *size, key).await;
    }
    let cids: Vec<CidLink> = blobs.iter().map(|(cid, ..)| cid.clone()).collect();
    reference_blobs(&f.pg, pg_uid, &did, &cids).await;
    reference_blobs(&f.store, store_uid, &did, &cids).await;

    let pg_meta =
        f.pg.blob
            .get_blob_metadata(&cids[0])
            .await
            .unwrap()
            .unwrap();
    let store_meta = f
        .store
        .blob
        .get_blob_metadata(&cids[0])
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pg_meta.mime_type, store_meta.mime_type);
    assert_eq!(pg_meta.size_bytes, store_meta.size_bytes);
    assert_eq!(pg_meta.storage_key, store_meta.storage_key);

    let mut expected = cids.clone();
    expected.sort();
    for (repos, uid) in [(&f.pg, pg_uid), (&f.store, store_uid)] {
        assert_eq!(
            repos.blob.count_distinct_record_blobs(uid).await.unwrap(),
            3
        );
        assert_eq!(repos.blob.count_stored_record_blobs(uid).await.unwrap(), 3);
        let listed = repos
            .blob
            .list_referenced_blobs(uid, None, 100)
            .await
            .unwrap();
        assert_eq!(listed, expected);
    }
}

#[tokio::test]
async fn parity_blob_pagination() {
    let f = ParityFixture::new().await;
    let did = test_did("blobpg");
    let (pg_uid, store_uid) = seed_repos(&f, &did, &test_handle("blobpg")).await;

    let cids: Vec<CidLink> = (0u8..8).map(|i| test_cid(200 + i)).collect();
    for (i, cid) in cids.iter().enumerate() {
        let key = format!("blobs/pg_{i}.bin");
        store_blob(&f.pg, cid, "application/octet-stream", 512, &key).await;
        store_blob(&f.store, cid, "application/octet-stream", 512, &key).await;
    }
    reference_blobs(&f.pg, pg_uid, &did, &cids).await;
    reference_blobs(&f.store, store_uid, &did, &cids).await;

    let mut pg_all = Vec::new();
    let mut store_all = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let pg_page =
            f.pg.blob
                .list_referenced_blobs(pg_uid, cursor.as_deref(), 3)
                .await
                .unwrap();
        let store_page = f
            .store
            .blob
            .list_referenced_blobs(store_uid, cursor.as_deref(), 3)
            .await
            .unwrap();
        assert_eq!(pg_page, store_page, "blob page mismatch");
        pg_all.extend(pg_page.iter().cloned());
        store_all.extend(store_page.iter().cloned());
        if pg_page.len() < 3 {
            break;
        }
        cursor = pg_page.last().map(|c| c.as_str().to_owned());
    }
    assert_eq!(pg_all.len(), 8);
    assert_eq!(store_all.len(), 8);
}

#[tokio::test]
async fn parity_blob_reupload_keeps_first_metadata() {
    let f = ParityFixture::new().await;
    let cid = test_cid(150);

    for repos in [&f.pg, &f.store] {
        store_blob(repos, &cid, "image/png", 1024, "blobs/dup.png").await;
        store_blob(repos, &cid, "application/octet-stream", 1024, "blobs/other").await;
        let meta = repos.blob.get_blob_metadata(&cid).await.unwrap().unwrap();
        assert_eq!(meta.mime_type, "image/png");
        assert_eq!(meta.storage_key, "blobs/dup.png");
    }
}

#[tokio::test]
async fn parity_blob_shared_between_repos() {
    let f = ParityFixture::new().await;

    let did_a = test_did("shareda");
    let did_b = test_did("sharedb");
    let did_c = test_did("sharedc");
    let (pg_a, store_a) = seed_repos(&f, &did_a, &test_handle("shareda")).await;
    let (pg_b, store_b) = seed_repos(&f, &did_b, &test_handle("sharedb")).await;
    let (pg_c, store_c) = seed_repos(&f, &did_c, &test_handle("sharedc")).await;

    let cid = test_cid(210);
    let shared = std::slice::from_ref(&cid);
    store_blob(&f.pg, &cid, "image/png", 100, "blobs/shared.png").await;
    store_blob(&f.store, &cid, "image/png", 100, "blobs/shared.png").await;
    reference_blobs(&f.pg, pg_a, &did_a, shared).await;
    reference_blobs(&f.pg, pg_b, &did_b, shared).await;
    reference_blobs(&f.store, store_a, &did_a, shared).await;
    reference_blobs(&f.store, store_b, &did_b, shared).await;

    let backends = [
        (&f.pg, [pg_a, pg_b], pg_c),
        (&f.store, [store_a, store_b], store_c),
    ];
    for (repos, referencing, other) in backends {
        for uid in referencing {
            let listed = repos
                .blob
                .list_referenced_blobs(uid, None, 100)
                .await
                .unwrap();
            assert_eq!(listed, vec![cid.clone()]);
            let blob = repos.blob.get_referenced_blob(uid, &cid).await.unwrap();
            assert!(blob.is_some());
        }
        let blob = repos.blob.get_referenced_blob(other, &cid).await.unwrap();
        assert!(blob.is_none());
    }
}

#[tokio::test]
async fn parity_unreferenced_blob_collection() {
    let f = ParityFixture::new().await;
    let did = test_did("gc");
    let (pg_uid, store_uid) = seed_repos(&f, &did, &test_handle("gc")).await;
    let referenced = test_cid(213);
    let unreferenced = test_cid(214);
    let taken_down = test_cid(215);
    let after_upload = chrono::Utc::now() + chrono::Duration::hours(1);
    let before_upload = chrono::Utc::now() - chrono::Duration::hours(1);
    let deleted_keys = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorder = Arc::clone(&deleted_keys);
    let delete_bytes = move |key: String| -> BlobStorageFuture<'static> {
        recorder.lock().unwrap().push(key);
        Box::pin(async { Ok(()) })
    };
    let failing_delete = |_: String| -> BlobStorageFuture<'static> {
        Box::pin(async { Err("storage unavailable".to_owned()) })
    };

    for (repos, uid) in [(&f.pg, pg_uid), (&f.store, store_uid)] {
        store_blob(repos, &referenced, "image/png", 100, "blobs/kept.png").await;
        store_blob(
            repos,
            &unreferenced,
            "image/png",
            100,
            unreferenced.as_str(),
        )
        .await;
        store_blob(repos, &taken_down, "image/png", 100, taken_down.as_str()).await;
        reference_blobs(repos, uid, &did, std::slice::from_ref(&referenced)).await;
        repos
            .blob
            .update_blob_takedown(&taken_down, Some("mod"))
            .await
            .unwrap();

        let candidates = repos
            .blob
            .list_unreferenced_blobs(after_upload, None, 1000)
            .await
            .unwrap();
        assert!(candidates.contains(&unreferenced));
        assert!(!candidates.contains(&referenced));
        assert!(!candidates.contains(&taken_down));

        for (cid, uploaded_before) in [
            (&referenced, after_upload),
            (&taken_down, after_upload),
            (&unreferenced, before_upload),
        ] {
            assert!(
                !repos
                    .blob
                    .delete_unreferenced_blob(cid, uploaded_before, &delete_bytes)
                    .await
                    .unwrap()
            );
        }

        assert!(
            repos
                .blob
                .delete_unreferenced_blob(&unreferenced, after_upload, &failing_delete)
                .await
                .is_err()
        );
        assert!(
            repos
                .blob
                .get_blob_metadata(&unreferenced)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            repos
                .blob
                .delete_unreferenced_blob(&unreferenced, after_upload, &delete_bytes)
                .await
                .unwrap()
        );
        assert!(
            repos
                .blob
                .get_blob_metadata(&unreferenced)
                .await
                .unwrap()
                .is_none()
        );
    }

    let key = unreferenced.as_str().to_owned();
    assert_eq!(*deleted_keys.lock().unwrap(), [key.clone(), key]);
}

#[tokio::test]
async fn blob_gc_pass_collects_only_unused_blobs() {
    let repos = create_store_repos().await;
    let did = test_did("gcpass");
    let dir = tempfile::tempdir().unwrap();
    let blob_store: Arc<dyn BlobStorage> =
        Arc::new(FilesystemBlobStorage::new(dir.path()).await.unwrap());
    let locks = BlobLocks::new();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let uid = seed_user(&repos, &did, &test_handle("gcpass")).await;
    let referenced = test_cid(216);
    let unreferenced = test_cid(217);
    let logo = test_cid(218);
    for cid in [&referenced, &unreferenced, &logo] {
        store_blob(&repos, cid, "image/png", 5, cid.as_str()).await;
        blob_store.put(cid.as_str(), b"bytes").await.unwrap();
    }
    reference_blobs(&repos, uid, &did, std::slice::from_ref(&referenced)).await;
    repos
        .infra
        .upsert_server_config("logo_cid", logo.as_str())
        .await
        .unwrap();
    let after_upload = chrono::Utc::now() + chrono::Duration::hours(1);
    let collect = || {
        collect_unreferenced_blobs(
            repos.infra.as_ref(),
            repos.blob.as_ref(),
            Arc::clone(&blob_store),
            &locks,
            after_upload,
            &shutdown,
        )
    };

    assert_eq!(collect().await.unwrap(), 0, "waits for the backfill marker");

    repos
        .infra
        .upsert_server_config(RECORD_BLOB_REFS_COMPLETE_KEY, "1")
        .await
        .unwrap();
    assert_eq!(collect().await.unwrap(), 1);

    assert!(blob_store.get(unreferenced.as_str()).await.is_err());
    for cid in [&referenced, &logo] {
        assert!(blob_store.get(cid.as_str()).await.is_ok());
    }
}

#[tokio::test]
async fn parity_missing_blobs() {
    let f = ParityFixture::new().await;
    let did = test_did("missing");
    let (pg_uid, store_uid) = seed_repos(&f, &did, &test_handle("missing")).await;
    let cid = test_cid(211);
    let expected_uri = test_at_uri(&did, &test_nsid("post"), &test_rkey("3kblob0"));

    for (repos, uid) in [(&f.pg, pg_uid), (&f.store, store_uid)] {
        reference_blobs(repos, uid, &did, std::slice::from_ref(&cid)).await;

        let missing = repos.blob.list_missing_blobs(uid, None, 100).await.unwrap();
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].blob_cid, cid);
        assert_eq!(missing[0].record_uri, expected_uri);
        assert_eq!(
            repos.blob.count_distinct_record_blobs(uid).await.unwrap(),
            1
        );
        assert_eq!(repos.blob.count_stored_record_blobs(uid).await.unwrap(), 0);

        store_blob(repos, &cid, "image/png", 100, "blobs/missing.png").await;
        let missing = repos.blob.list_missing_blobs(uid, None, 100).await.unwrap();
        assert!(missing.is_empty());
        assert_eq!(repos.blob.count_stored_record_blobs(uid).await.unwrap(), 1);
    }
}

#[tokio::test]
async fn parity_get_all_records() {
    let f = ParityFixture::new().await;
    let did = test_did("allrec");
    let handle = test_handle("allrec");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let post_ns = test_nsid("post");
    let like_ns = Nsid::new("app.bsky.feed.like").unwrap();

    let posts = vec![
        (test_rkey("3laaaaaaaaa01"), test_cid(1)),
        (test_rkey("3laaaaaaaaa02"), test_cid(2)),
    ];
    let likes = vec![(test_rkey("3laaaaaaaaa03"), test_cid(3))];

    seed_records(&f.pg, pg_uid, &post_ns, &posts).await;
    seed_records(&f.pg, pg_uid, &like_ns, &likes).await;
    seed_records(&f.store, store_uid, &post_ns, &posts).await;
    seed_records(&f.store, store_uid, &like_ns, &likes).await;

    let mut pg_all = f.pg.repo.get_all_records(pg_uid).await.unwrap();
    let mut store_all = f.store.repo.get_all_records(store_uid).await.unwrap();

    pg_all.sort_by(|a, b| {
        a.collection
            .as_str()
            .cmp(b.collection.as_str())
            .then(a.rkey.as_str().cmp(b.rkey.as_str()))
    });
    store_all.sort_by(|a, b| {
        a.collection
            .as_str()
            .cmp(b.collection.as_str())
            .then(a.rkey.as_str().cmp(b.rkey.as_str()))
    });

    assert_eq!(pg_all.len(), store_all.len());
    pg_all.iter().zip(store_all.iter()).for_each(|(p, s)| {
        assert_eq!(p.collection.as_str(), s.collection.as_str());
        assert_eq!(p.rkey.as_str(), s.rkey.as_str());
        assert_eq!(p.record_cid.as_str(), s.record_cid.as_str());
    });
}

#[tokio::test]
async fn parity_comms_queue() {
    let f = ParityFixture::new().await;
    let did = test_did("comms");
    let handle = test_handle("comms");
    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let pg_id =
        f.pg.infra
            .enqueue_comms(OutboundMessage {
                user_id: pg_uid,
                recipient: Recipient::new(CommsChannel::Email, "test@jola.dev").unwrap(),
                kind: CommsMessageType::Welcome,
                subject: Some("Welcome".into()),
                body: "Welcome body".into(),
                html_body: None,
            })
            .await
            .unwrap();

    let store_id = f
        .store
        .infra
        .enqueue_comms(OutboundMessage {
            user_id: store_uid,
            recipient: Recipient::new(CommsChannel::Email, "test@jola.dev").unwrap(),
            kind: CommsMessageType::Welcome,
            subject: Some("Welcome".into()),
            body: "Welcome body".into(),
            html_body: None,
        })
        .await
        .unwrap();

    assert_ne!(pg_id, Uuid::nil());
    assert_ne!(store_id, Uuid::nil());

    let pg_latest =
        f.pg.infra
            .get_latest_comms_for_user(pg_uid, CommsMessageType::Welcome, 10)
            .await
            .unwrap();
    let store_latest = f
        .store
        .infra
        .get_latest_comms_for_user(store_uid, CommsMessageType::Welcome, 10)
        .await
        .unwrap();

    assert_eq!(pg_latest.len(), store_latest.len());
    assert_eq!(pg_latest[0].body, store_latest[0].body);

    let pg_count =
        f.pg.infra
            .count_comms_by_type(pg_uid, CommsMessageType::Welcome)
            .await
            .unwrap();
    let store_count = f
        .store
        .infra
        .count_comms_by_type(store_uid, CommsMessageType::Welcome)
        .await
        .unwrap();
    assert_eq!(pg_count, store_count);
    assert_eq!(pg_count, 1);
}

#[tokio::test]
async fn parity_invite_codes() {
    let f = ParityFixture::new().await;
    let did = test_did("invite");
    let handle = test_handle("invite");
    let _ = seed_repos(&f, &did, &handle).await;
    let code = tranquil_types::InviteCode::from(format!("parity-invite-{}", Uuid::new_v4()));

    let pg_created = f.pg.infra.create_invite_code(&code, 5, &did).await.unwrap();
    let store_created = f
        .store
        .infra
        .create_invite_code(&code, 5, &did)
        .await
        .unwrap();
    assert_eq!(pg_created, store_created);

    let pg_uses =
        f.pg.infra
            .get_invite_code_available_uses(&code)
            .await
            .unwrap();
    let store_uses = f
        .store
        .infra
        .get_invite_code_available_uses(&code)
        .await
        .unwrap();
    assert_eq!(pg_uses, store_uses);
    assert_eq!(pg_uses, Some(5));
}

#[tokio::test]
async fn parity_account_preferences() {
    let f = ParityFixture::new().await;
    let did = test_did("prefs");
    let handle = test_handle("prefs");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let pref_value = serde_json::json!({
        "$type": "app.bsky.actor.defs#adultContentPref",
        "enabled": false
    });

    f.pg.infra
        .upsert_account_preference(
            pg_uid,
            "app.bsky.actor.defs#adultContentPref/0",
            pref_value.clone(),
        )
        .await
        .unwrap();
    f.store
        .infra
        .upsert_account_preference(
            store_uid,
            "app.bsky.actor.defs#adultContentPref/0",
            pref_value,
        )
        .await
        .unwrap();

    let mut pg_prefs = f.pg.infra.get_account_preferences(pg_uid).await.unwrap();
    let mut store_prefs = f
        .store
        .infra
        .get_account_preferences(store_uid)
        .await
        .unwrap();

    pg_prefs.sort_by(|a, b| a.0.cmp(&b.0));
    store_prefs.sort_by(|a, b| a.0.cmp(&b.0));

    assert_eq!(pg_prefs.len(), store_prefs.len());
    pg_prefs.iter().zip(store_prefs.iter()).for_each(|(p, s)| {
        assert_eq!(p.0, s.0);
        assert_eq!(p.1, s.1);
    });
}

#[tokio::test]
async fn parity_record_upsert_overwrites() {
    let f = ParityFixture::new().await;
    let did = test_did("upsert");
    let handle = test_handle("upsert");
    let collection = test_nsid("post");
    let rkey = test_rkey("3laaaaaaaaa01");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let cid_v1 = test_cid(1);
    seed_records(
        &f.pg,
        pg_uid,
        &collection,
        &[(rkey.clone(), cid_v1.clone())],
    )
    .await;
    seed_records(
        &f.store,
        store_uid,
        &collection,
        &[(rkey.clone(), cid_v1.clone())],
    )
    .await;

    let cid_v2 = test_cid(2);
    seed_records(
        &f.pg,
        pg_uid,
        &collection,
        &[(rkey.clone(), cid_v2.clone())],
    )
    .await;
    seed_records(
        &f.store,
        store_uid,
        &collection,
        &[(rkey.clone(), cid_v2.clone())],
    )
    .await;

    let pg_cid =
        f.pg.repo
            .get_record_cid(pg_uid, &collection, &rkey)
            .await
            .unwrap();
    let store_cid = f
        .store
        .repo
        .get_record_cid(store_uid, &collection, &rkey)
        .await
        .unwrap();
    assert_eq!(pg_cid, store_cid);
    assert_eq!(pg_cid.unwrap().as_str(), cid_v2.as_str());

    let pg_count = f.pg.repo.count_records(pg_uid).await.unwrap();
    let store_count = f.store.repo.count_records(store_uid).await.unwrap();
    assert_eq!(pg_count, 1);
    assert_eq!(store_count, 1);
}

#[tokio::test]
async fn parity_empty_queries() {
    let f = ParityFixture::new().await;
    let did = test_did("empty");
    let handle = test_handle("empty");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let pg_records =
        f.pg.repo
            .list_records(pg_uid, &collection, None, 100, false, None, None)
            .await
            .unwrap();
    let store_records = f
        .store
        .repo
        .list_records(store_uid, &collection, None, 100, false, None, None)
        .await
        .unwrap();
    assert_eq!(pg_records.len(), 0);
    assert_eq!(store_records.len(), 0);

    let pg_colls = f.pg.repo.list_collections(pg_uid).await.unwrap();
    let store_colls = f.store.repo.list_collections(store_uid).await.unwrap();
    assert_eq!(pg_colls.len(), 0);
    assert_eq!(store_colls.len(), 0);

    let pg_count = f.pg.repo.count_records(pg_uid).await.unwrap();
    let store_count = f.store.repo.count_records(store_uid).await.unwrap();
    assert_eq!(pg_count, 0);
    assert_eq!(store_count, 0);

    let pg_blobs =
        f.pg.blob
            .list_referenced_blobs(pg_uid, None, 100)
            .await
            .unwrap();
    let store_blobs = f
        .store
        .blob
        .list_referenced_blobs(store_uid, None, 100)
        .await
        .unwrap();
    assert_eq!(pg_blobs.len(), 0);
    assert_eq!(store_blobs.len(), 0);

    let nonexistent_cid = test_cid(255);
    let pg_meta = f.pg.blob.get_blob_metadata(&nonexistent_cid).await.unwrap();
    let store_meta = f
        .store
        .blob
        .get_blob_metadata(&nonexistent_cid)
        .await
        .unwrap();
    assert_eq!(pg_meta.is_none(), store_meta.is_none());
}

#[tokio::test]
async fn parity_deletion_requests() {
    let f = ParityFixture::new().await;
    let did = test_did("delreq");
    let handle = test_handle("delreq");
    let _ = seed_repos(&f, &did, &handle).await;
    let token = format!("del-token-{}", Uuid::new_v4());
    let expires = chrono::Utc::now() + chrono::Duration::hours(24);

    f.pg.infra
        .create_deletion_request(&token, &did, expires)
        .await
        .unwrap();
    f.store
        .infra
        .create_deletion_request(&token, &did, expires)
        .await
        .unwrap();

    let pg_req = f.pg.infra.get_deletion_request(&token).await.unwrap();
    let store_req = f.store.infra.get_deletion_request(&token).await.unwrap();
    assert!(pg_req.is_some());
    assert!(store_req.is_some());
    assert_eq!(
        pg_req.as_ref().unwrap().did,
        store_req.as_ref().unwrap().did
    );

    let pg_by_did = f.pg.infra.get_deletion_request_by_did(&did).await.unwrap();
    let store_by_did = f
        .store
        .infra
        .get_deletion_request_by_did(&did)
        .await
        .unwrap();
    assert!(pg_by_did.is_some());
    assert!(store_by_did.is_some());
    assert_eq!(pg_by_did.unwrap().token, store_by_did.unwrap().token);

    f.pg.infra.delete_deletion_request(&token).await.unwrap();
    f.store.infra.delete_deletion_request(&token).await.unwrap();

    let pg_gone = f.pg.infra.get_deletion_request(&token).await.unwrap();
    let store_gone = f.store.infra.get_deletion_request(&token).await.unwrap();
    assert!(pg_gone.is_none());
    assert!(store_gone.is_none());
}

#[tokio::test]
async fn parity_signing_key_reservation() {
    let f = ParityFixture::new().await;
    let did = test_did("sigkey");
    let expires = chrono::Utc::now() + chrono::Duration::hours(1);
    let pub_key = Did::new(format!("did:key:z6Mk{}", Uuid::new_v4().simple())).expect("valid DID");
    let priv_bytes = vec![1u8, 2, 3, 4, 5, 6, 7, 8];

    f.pg.infra
        .reserve_signing_key(Some(&did), &pub_key, &priv_bytes, expires)
        .await
        .unwrap();
    f.store
        .infra
        .reserve_signing_key(Some(&did), &pub_key, &priv_bytes, expires)
        .await
        .unwrap();

    let pg_key = f.pg.infra.get_reserved_signing_key(&pub_key).await.unwrap();
    let store_key = f
        .store
        .infra
        .get_reserved_signing_key(&pub_key)
        .await
        .unwrap();
    assert!(pg_key.is_some());
    assert!(store_key.is_some());
    assert_eq!(
        pg_key.unwrap().private_key_bytes,
        store_key.unwrap().private_key_bytes
    );

    let pg_full =
        f.pg.infra
            .get_reserved_signing_key_full(&pub_key)
            .await
            .unwrap();
    let store_full = f
        .store
        .infra
        .get_reserved_signing_key_full(&pub_key)
        .await
        .unwrap();
    assert!(pg_full.is_some());
    assert!(store_full.is_some());
    let pg_f = pg_full.unwrap();
    let store_f = store_full.unwrap();
    assert_eq!(pg_f.public_key_did_key, store_f.public_key_did_key);
    assert_eq!(pg_f.did, store_f.did);
}

#[tokio::test]
async fn parity_kem_key_reservation() {
    let f = ParityFixture::new().await;
    let did = test_did("sigkey");
    let expires = chrono::Utc::now() + chrono::Duration::hours(1);
    let pub_key = Did::new(format!("did:key:z6Mk{}", Uuid::new_v4().simple())).expect("valid DID");
    let priv_bytes = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
    let encryption_version: i32 = 1;

    f.pg.infra
        .reserve_kem_key(
            Some(&did),
            &pub_key,
            &priv_bytes,
            expires,
            encryption_version,
        )
        .await
        .unwrap();
    f.store
        .infra
        .reserve_kem_key(
            Some(&did),
            &pub_key,
            &priv_bytes,
            expires,
            encryption_version,
        )
        .await
        .unwrap();

    let pg_key =
        f.pg.infra
            .get_reserved_kem_key(&pub_key)
            .await
            .unwrap()
            .unwrap();
    let store_key = f
        .store
        .infra
        .get_reserved_kem_key(&pub_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pg_key.private_key_bytes, store_key.private_key_bytes);
    assert_eq!(pg_key.encryption_version, store_key.encryption_version);
}

#[tokio::test]
async fn parity_repo_root_operations() {
    let f = ParityFixture::new().await;
    let did = test_did("root");
    let handle = test_handle("root");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let pg_root = f.pg.repo.get_repo_root_by_did(&did).await.unwrap();
    let store_root = f.store.repo.get_repo_root_by_did(&did).await.unwrap();
    assert_eq!(pg_root, store_root);

    let new_root = test_cid(99);
    let rev1 = Tid::new("3k2aaaaaaaaab").expect("valid TID");
    f.pg.repo
        .update_repo_root(pg_uid, &new_root, &rev1)
        .await
        .unwrap();
    f.store
        .repo
        .update_repo_root(store_uid, &new_root, &rev1)
        .await
        .unwrap();

    let pg_updated = f.pg.repo.get_repo_root_by_did(&did).await.unwrap();
    let store_updated = f.store.repo.get_repo_root_by_did(&did).await.unwrap();
    assert_eq!(pg_updated, store_updated);
    assert_eq!(pg_updated.unwrap().as_str(), new_root.as_str());

    let pg_info = f.pg.repo.get_repo(pg_uid).await.unwrap().unwrap();
    let store_info = f.store.repo.get_repo(store_uid).await.unwrap().unwrap();
    assert_eq!(pg_info.repo_rev, store_info.repo_rev);
    assert_eq!(
        pg_info.repo_root_cid.as_str(),
        store_info.repo_root_cid.as_str()
    );
}

#[tokio::test]
async fn parity_delete_all_records() {
    let f = ParityFixture::new().await;
    let did = test_did("delall");
    let handle = test_handle("delall");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let records: Vec<(Rkey, CidLink)> = (0u8..5)
        .map(|i| (test_rkey(&format!("3l{:02}aaaaaaaaa", i)), test_cid(i + 1)))
        .collect();

    seed_records(&f.pg, pg_uid, &collection, &records).await;
    seed_records(&f.store, store_uid, &collection, &records).await;

    f.pg.repo.delete_all_records(pg_uid).await.unwrap();
    f.store.repo.delete_all_records(store_uid).await.unwrap();

    let pg_count = f.pg.repo.count_records(pg_uid).await.unwrap();
    let store_count = f.store.repo.count_records(store_uid).await.unwrap();
    assert_eq!(pg_count, 0);
    assert_eq!(store_count, 0);

    let pg_colls = f.pg.repo.list_collections(pg_uid).await.unwrap();
    let store_colls = f.store.repo.list_collections(store_uid).await.unwrap();
    assert_eq!(pg_colls.len(), 0);
    assert_eq!(store_colls.len(), 0);
}

#[tokio::test]
async fn parity_account_deletion_clears_records_on_reregister() {
    let f = ParityFixture::new().await;
    let did = test_did("cuttle");
    let handle = test_handle("cuttle");
    let collection = test_nsid("post");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let records: Vec<(Rkey, CidLink)> = (0u8..3)
        .map(|i| (test_rkey(&format!("3l{:02}aaaaaaaaa", i)), test_cid(i + 1)))
        .collect();
    seed_records(&f.pg, pg_uid, &collection, &records).await;
    seed_records(&f.store, store_uid, &collection, &records).await;

    f.pg.user
        .delete_account_complete(pg_uid, &did)
        .await
        .unwrap();
    f.store
        .user
        .delete_account_complete(store_uid, &did)
        .await
        .unwrap();

    let (pg_uid2, store_uid2) = seed_repos(&f, &did, &handle).await;

    assert_eq!(f.pg.repo.count_records(pg_uid2).await.unwrap(), 0);
    assert_eq!(f.store.repo.count_records(store_uid2).await.unwrap(), 0);
}

#[tokio::test]
async fn user_kem_key_tests() {
    let f = ParityFixture::new().await;
    let did = test_did("kemcuttle");
    let handle = test_handle("kemcuttle");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let key_bytes = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
    let encryption_version: i32 = 1;

    let new_pg_user_kem_key = f.pg.user.get_user_kem_key_by_id(pg_uid).await.unwrap();
    let new_store_user_kem_key = f
        .store
        .user
        .get_user_kem_key_by_id(store_uid)
        .await
        .unwrap();

    assert!(new_pg_user_kem_key.is_none());
    assert!(new_store_user_kem_key.is_none());

    f.pg.user
        .insert_user_kem_key(pg_uid, &key_bytes, encryption_version)
        .await
        .unwrap();
    f.store
        .user
        .insert_user_kem_key(store_uid, &key_bytes, encryption_version)
        .await
        .unwrap();

    let pg_user_kem_key =
        f.pg.user
            .get_user_kem_key_by_id(pg_uid)
            .await
            .unwrap()
            .unwrap();
    let store_user_kem_key = f
        .store
        .user
        .get_user_kem_key_by_id(store_uid)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(pg_user_kem_key.key_bytes, key_bytes);
    assert_eq!(store_user_kem_key.key_bytes, key_bytes);

    let pg_result =
        f.pg.user
            .insert_user_kem_key(pg_uid, &key_bytes, encryption_version)
            .await;
    let store_result = f
        .store
        .user
        .insert_user_kem_key(store_uid, &key_bytes, encryption_version)
        .await;

    assert!(pg_result.is_err());
    assert!(store_result.is_err());
}

#[tokio::test]
async fn user_with_passkey_kem_key_tests() {
    let f = ParityFixture::new().await;
    let did = test_did("passkeycuttle");
    let handle = test_handle("passkeycuttle");

    let pg_uid = seed_passkey_user(&f.pg, &did, &handle).await;
    let store_uid = seed_passkey_user(&f.store, &did, &handle).await;

    let pg_user_kem_key = f.pg.user.get_user_kem_key_by_id(pg_uid).await.unwrap();
    let store_user_kem_key = f
        .store
        .user
        .get_user_kem_key_by_id(store_uid)
        .await
        .unwrap();

    assert!(pg_user_kem_key.is_some());
    assert!(store_user_kem_key.is_some());
}

#[tokio::test]
async fn parity_plc_tokens() {
    let f = ParityFixture::new().await;
    let did = test_did("plctok");
    let handle = test_handle("plctok");

    let (pg_uid, store_uid) = seed_repos(&f, &did, &handle).await;

    let token = format!("plc-{}", Uuid::new_v4());
    let expires = chrono::Utc::now() + chrono::Duration::hours(1);

    f.pg.infra
        .insert_plc_token(pg_uid, &token, expires)
        .await
        .unwrap();
    f.store
        .infra
        .insert_plc_token(store_uid, &token, expires)
        .await
        .unwrap();

    let pg_expiry =
        f.pg.infra
            .get_plc_token_expiry(pg_uid, &token)
            .await
            .unwrap();
    let store_expiry = f
        .store
        .infra
        .get_plc_token_expiry(store_uid, &token)
        .await
        .unwrap();
    assert!(pg_expiry.is_some());
    assert!(store_expiry.is_some());

    let pg_by_did = f.pg.infra.get_plc_tokens_by_did(&did).await.unwrap();
    let store_by_did = f.store.infra.get_plc_tokens_by_did(&did).await.unwrap();
    assert_eq!(pg_by_did.len(), store_by_did.len());

    let pg_count = f.pg.infra.count_plc_tokens_by_did(&did).await.unwrap();
    let store_count = f.store.infra.count_plc_tokens_by_did(&did).await.unwrap();
    assert_eq!(pg_count, store_count);
    assert_eq!(pg_count, 1);

    f.pg.infra.delete_plc_token(pg_uid, &token).await.unwrap();
    f.store
        .infra
        .delete_plc_token(store_uid, &token)
        .await
        .unwrap();

    let pg_gone =
        f.pg.infra
            .get_plc_token_expiry(pg_uid, &token)
            .await
            .unwrap();
    let store_gone = f
        .store
        .infra
        .get_plc_token_expiry(store_uid, &token)
        .await
        .unwrap();
    assert!(pg_gone.is_none());
    assert!(store_gone.is_none());
}

#[tokio::test]
async fn parity_blob_takedown() {
    let f = ParityFixture::new().await;
    let did = test_did("blobdel");
    let handle = test_handle("blobdel");

    seed_repos(&f, &did, &handle).await;

    let cid = test_cid(180);
    store_blob(&f.pg, &cid, "image/png", 1024, "blobs/td.png").await;
    store_blob(&f.store, &cid, "image/png", 1024, "blobs/td.png").await;

    let pg_td =
        f.pg.blob
            .update_blob_takedown(&cid, Some("mod-action-1"))
            .await
            .unwrap();
    let store_td = f
        .store
        .blob
        .update_blob_takedown(&cid, Some("mod-action-1"))
        .await
        .unwrap();
    assert_eq!(pg_td, store_td);

    let pg_with_td = f.pg.blob.get_blob_with_takedown(&cid).await.unwrap();
    let store_with_td = f.store.blob.get_blob_with_takedown(&cid).await.unwrap();
    assert_eq!(
        pg_with_td.as_ref().map(|b| b.takedown_ref.as_deref()),
        store_with_td.as_ref().map(|b| b.takedown_ref.as_deref())
    );
}

#[tokio::test]
async fn parity_prune_events_older_than() {
    let f = ParityFixture::new().await;
    let did = test_did("prune");

    let event = tranquil_db_traits::CommitEventData {
        did: did.clone(),
        event_type: tranquil_db_traits::RepoEventType::Commit,
        commit_cid: Some(test_cid(1)),
        prev_cid: None,
        ops: None,
        blobs: None,
        blocks: None,
        prev_data_cid: None,
        rev: Some(Tid::new("3k2aaaaaaaaaa").expect("valid TID")),
    };

    let baseline = f.pg.repo.get_max_seq().await.unwrap();
    f.pg.repo.insert_commit_event(&event).await.unwrap();
    f.store.repo.insert_commit_event(&event).await.unwrap();
    let pg_seq = crate::common::sequenced_event_for_did(&f.pg, baseline, &did)
        .await
        .seq;

    let past_cutoff = chrono::Utc::now() - chrono::Duration::hours(24);
    let pg_pruned_past =
        f.pg.repo
            .prune_events_older_than(past_cutoff)
            .await
            .unwrap();
    let store_pruned_past = f
        .store
        .repo
        .prune_events_older_than(past_cutoff)
        .await
        .unwrap();
    assert!(
        pg_pruned_past.is_zero(),
        "past cutoff should not prune fresh events on pg, got {pg_pruned_past:?}"
    );
    assert!(
        store_pruned_past.is_zero(),
        "past cutoff should not prune fresh events on store, got {store_pruned_past:?}"
    );
    assert!(
        matches!(pg_pruned_past, tranquil_db_traits::PruneCount::Rows(_)),
        "pg backend must report row counts"
    );
    assert!(
        matches!(
            store_pruned_past,
            tranquil_db_traits::PruneCount::Segments(_)
        ),
        "store backend must report segment counts"
    );

    let future_cutoff = chrono::Utc::now() + chrono::Duration::hours(24);
    let pg_pruned_future =
        f.pg.repo
            .prune_events_older_than(future_cutoff)
            .await
            .unwrap();
    assert!(
        pg_pruned_future.count() > 0,
        "future cutoff should prune at least one row on pg, got {pg_pruned_future:?}"
    );

    let pg_after = f.pg.repo.get_event_by_seq(pg_seq).await.unwrap();
    assert!(
        pg_after.is_none(),
        "pruned pg event must no longer be readable"
    );

    let store_max_before = f.store.repo.get_max_seq().await.unwrap();
    let _ = f
        .store
        .repo
        .prune_events_older_than(future_cutoff)
        .await
        .unwrap();
    let store_max_after = f.store.repo.get_max_seq().await.unwrap();
    assert_eq!(
        store_max_after, store_max_before,
        "store retention must not regress max_seq"
    );
}
