use sqlx::PgPool;
use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tranquil_db_traits::Repositories;
use tranquil_pds::repo::{AnyBlockStore, PostgresBlockStore};
use tranquil_pds::state::AppState;

pub async fn from_config(
    shutdown: CancellationToken,
) -> Result<AppState, Box<dyn Error + Send + Sync>> {
    let cfg = tranquil_config::get();

    let mut state = match cfg.storage.repo_backend() {
        tranquil_config::RepoBackend::TranquilStore => {
            tracing::info!(
                "tranquil-store repo backend active. Thank you so much for believing in us!"
            );
            from_store(shutdown).await
        }
        tranquil_config::RepoBackend::Postgres => {
            let database_url = cfg
                .database
                .url
                .as_deref()
                .ok_or("database.url is required when storage.repo_backend is \"postgres\"")?;
            let max_connections = cfg.database.max_connections;
            let min_connections = cfg.database.min_connections;
            let acquire_timeout_secs = cfg.database.acquire_timeout_secs;

            tracing::info!(
                "Configuring database pool: max={}, min={}, acquire_timeout={}s",
                max_connections,
                min_connections,
                acquire_timeout_secs
            );

            let db = sqlx::postgres::PgPoolOptions::new()
                .max_connections(max_connections)
                .min_connections(min_connections)
                .acquire_timeout(std::time::Duration::from_secs(acquire_timeout_secs))
                .idle_timeout(std::time::Duration::from_secs(300))
                .max_lifetime(std::time::Duration::from_secs(1800))
                .connect(database_url)
                .await
                .map_err(|e| format!("Failed to connect to Postgres: {}", e))?;

            sqlx::migrate!("../../migrations")
                .run(&db)
                .await
                .map_err(|e| format!("Failed to run migrations: {}", e))?;

            from_db(db, shutdown).await
        }
    };

    if cfg.server.invite_code_required && state.repos.user.count_users().await.unwrap_or(1) == 0 {
        let code = tranquil_pds::util::gen_invite_code();
        tracing::info!(
            "No users exist and invite codes are required. Bootstrap invite code: {}",
            code
        );
        state.bootstrap_invite_code = Some(code);
    }

    Ok(state)
}

pub async fn from_db(db: PgPool, shutdown: CancellationToken) -> AppState {
    let cfg = tranquil_config::get();
    let (repos, block_store, signal_store_provider, eventlog_segments_dir): (
        Repositories,
        AnyBlockStore,
        Option<Arc<dyn tranquil_pds::comms::SignalStoreProvider>>,
        Option<PathBuf>,
    ) = match cfg.storage.repo_backend() == tranquil_config::RepoBackend::TranquilStore {
        true => {
            let wiring = wire_tranquil_store(&cfg.tranquil_store, shutdown.clone());
            (
                wiring.repos,
                AnyBlockStore::TranquilStore(wiring.blockstore),
                Some(wiring.signal_provider),
                Some(wiring.segments_dir),
            )
        }
        false => {
            let repos = tranquil_db::postgres_repositories(db.clone());
            let provider: Arc<dyn tranquil_pds::comms::SignalStoreProvider> =
                Arc::new(tranquil_signal::PgSignalStoreProvider { pool: db.clone() });
            (
                repos,
                AnyBlockStore::Postgres(PostgresBlockStore::new(db)),
                Some(provider),
                None,
            )
        }
    };

    AppState::new(
        repos,
        block_store,
        signal_store_provider,
        eventlog_segments_dir,
        shutdown,
    )
    .await
}

pub async fn from_store(shutdown: CancellationToken) -> AppState {
    let cfg = tranquil_config::get();
    let wiring = wire_tranquil_store(&cfg.tranquil_store, shutdown.clone());

    AppState::new(
        wiring.repos,
        AnyBlockStore::TranquilStore(wiring.blockstore),
        Some(wiring.signal_provider),
        Some(wiring.segments_dir),
        shutdown,
    )
    .await
}

pub async fn from_store_at(data_dir: &std::path::Path, shutdown: CancellationToken) -> AppState {
    let base = &tranquil_config::get().tranquil_store;
    let store_cfg = tranquil_config::TranquilStoreConfig {
        data_dir: data_dir.to_string_lossy().into_owned(),
        memory_budget_mb: base.memory_budget_mb,
        handler_threads: base.handler_threads,
        eventlog_pending_bytes_budget: base.eventlog_pending_bytes_budget,
        eventlog_max_event_payload: base.eventlog_max_event_payload,
        max_blockstore_file_size: base.max_blockstore_file_size,
        max_eventlog_segment_size: base.max_eventlog_segment_size,
    };
    let wiring = wire_tranquil_store(&store_cfg, shutdown.clone());

    AppState::new(
        wiring.repos,
        AnyBlockStore::TranquilStore(wiring.blockstore),
        Some(wiring.signal_provider),
        Some(wiring.segments_dir),
        shutdown,
    )
    .await
}

struct TranquilStoreWiring {
    blockstore: tranquil_store::blockstore::TranquilBlockStore<
        tranquil_store::RealIO,
        tranquil_store::SystemClock,
    >,
    signal_provider: Arc<dyn tranquil_pds::comms::SignalStoreProvider>,
    repos: Repositories,
    segments_dir: PathBuf,
}

fn migrate_delegation_preset_scopes(metastore: &tranquil_store::metastore::Metastore) {
    const OWNER: &str = concat!(
        "atproto repo:* blob:*/* rpc:* identity:* account:*?action=manage ",
        "transition:generic transition:chat.bsky transition:email"
    );
    const ADMIN: &str = "atproto repo:* blob:*/* rpc:* account:*?action=manage";
    const EDITOR: &str =
        "atproto repo:*?action=create repo:*?action=update repo:*?action=delete blob:*/* rpc:*";

    const V1_MARKER: &str = "migration:delegation_preset_scopes_v1";
    const V1_LEGACY_OWNER: &str = "atproto";
    const V1_LEGACY_EDITOR: &str =
        "repo:*?action=create repo:*?action=update repo:*?action=delete blob:*/*";

    // v2 adds `rpc:*` to the writing presets
    // Without it delegated sessions can't hold rpc scopes
    const V2_MARKER: &str = "migration:delegation_preset_scopes_v2";
    const V2_LEGACY_OWNER: &str = "atproto repo:* blob:*/* identity:* account:*?action=manage";
    const V2_LEGACY_ADMIN: &str = "atproto repo:* blob:*/* account:*?action=manage";
    const V2_LEGACY_EDITOR: &str =
        "atproto repo:*?action=create repo:*?action=update repo:*?action=delete blob:*/*";

    // v3 adds the `transition:` scopes to the owner preset
    // Without them an owner-level delegation withholds all transition scopes
    const V3_MARKER: &str = "migration:delegation_preset_scopes_v3";
    const V3_LEGACY_OWNER: &str =
        "atproto repo:* blob:*/* rpc:* identity:* account:*?action=manage";

    let passes: [(&str, &[(&str, &str)]); 3] = [
        (
            V1_MARKER,
            &[(V1_LEGACY_OWNER, OWNER), (V1_LEGACY_EDITOR, EDITOR)],
        ),
        (
            V2_MARKER,
            &[
                (V2_LEGACY_OWNER, OWNER),
                (V2_LEGACY_ADMIN, ADMIN),
                (V2_LEGACY_EDITOR, EDITOR),
            ],
        ),
        (V3_MARKER, &[(V3_LEGACY_OWNER, OWNER)]),
    ];

    let infra = metastore.infra_ops();
    let ops = metastore.delegation_ops();

    for (marker, remaps) in passes {
        if infra.get_server_config(marker).ok().flatten().is_some() {
            continue;
        }

        let mut migrated = 0usize;
        for (from, to) in remaps {
            match ops.remap_grant_scopes(from, to) {
                Ok(n) => migrated += n,
                Err(e) => {
                    tracing::error!(error = ?e, marker, from, "delegation scope migration failed, will retry on next start");
                    return;
                }
            }
        }

        if migrated > 0 {
            tracing::info!(
                marker,
                migrated,
                "upgraded legacy delegation grants to preset scopes"
            );
        }

        if let Err(e) = infra.upsert_server_config(marker, "done") {
            tracing::error!(error = ?e, marker, "failed to record delegation scope migration marker, will retry");
            return;
        }
    }
}

fn migrate_app_password_scopes(metastore: &tranquil_store::metastore::Metastore) {
    const MARKER: &str = "migration:app_password_scopes_v1";
    // Old read-only app passwords rely on `rpc:app.bsky.*` which is not a valid scope.
    // This rewrites the scope strings to list out the specific methods instead, and excludes
    // write methods that were previously accidentally included, like `chat.bsky.convo.sendMessage`.
    const LEGACY_READ_ONLY: &str =
        "rpc:app.bsky.*?aud=* rpc:chat.bsky.*?aud=* account:status?action=read";
    const READ_ONLY: &str = include_str!("read_only_app_password_scopes_v1.txt");
    // App passwords that pre-date the strict type-safe scope introduction don't have the
    // `atproto` scope. This adds it so they can parse correctly.
    const ATPROTO: &str = "atproto";

    let infra = metastore.infra_ops();
    if infra.get_server_config(MARKER).ok().flatten().is_some() {
        return;
    }

    let rewritten = metastore
        .session_ops()
        .rewrite_scopes(|scopes| match scopes {
            LEGACY_READ_ONLY => Some(format!("{ATPROTO} {READ_ONLY}")),
            other if other.split_whitespace().any(|scope| scope == ATPROTO) => None,
            other => Some(format!("{ATPROTO} {other}")),
        });
    match rewritten {
        Ok(0) => {}
        Ok(migrated) => tracing::info!(
            marker = MARKER,
            migrated,
            "rewrote the scopes of app passwords and their sessions"
        ),
        Err(e) => {
            tracing::error!(error = ?e, marker = MARKER, "app password scope migration failed, will retry on next start");
            return;
        }
    }

    if let Err(e) = infra.upsert_server_config(MARKER, "done") {
        tracing::error!(error = ?e, marker = MARKER, "failed to record app password scope migration marker, will retry");
    }
}

fn wire_tranquil_store(
    store_cfg: &tranquil_config::TranquilStoreConfig,
    shutdown: CancellationToken,
) -> TranquilStoreWiring {
    use tranquil_store::RealIO;
    use tranquil_store::blockstore::{BlockStoreConfig, TranquilBlockStore};
    use tranquil_store::eventlog::{EventLog, EventLogBridge, EventLogConfig};
    use tranquil_store::metastore::client::MetastoreClient;
    use tranquil_store::metastore::handler::HandlerPool;
    use tranquil_store::metastore::partitions::Partition;
    use tranquil_store::metastore::{Metastore, MetastoreConfig};

    let base_dir = PathBuf::from(&store_cfg.data_dir);
    let data_dir = match std::env::var("TRANQUIL_PDS_TEST_INFRA_READY").as_deref() {
        Ok("1") => base_dir.join(format!("pid-{}", std::process::id())),
        _ => base_dir,
    };
    let metastore_dir = data_dir.join("metastore");
    let segments_dir = data_dir.join("eventlog").join("segments");
    let blockstore_data_dir = data_dir.join("blockstore").join("data");
    let blockstore_index_dir = data_dir.join("blockstore").join("index");

    std::fs::create_dir_all(&metastore_dir).expect("failed to create metastore directory");
    std::fs::create_dir_all(&segments_dir).expect("failed to create eventlog segments directory");
    std::fs::create_dir_all(&blockstore_data_dir)
        .expect("failed to create blockstore data directory");
    std::fs::create_dir_all(&blockstore_index_dir)
        .expect("failed to create blockstore index directory");

    let metastore_config = store_cfg
        .memory_budget_mb
        .map(|mb| MetastoreConfig {
            cache_size_bytes: mb.saturating_mul(1024 * 1024),
        })
        .unwrap_or_default();

    let metastore =
        Metastore::open(&metastore_dir, metastore_config).expect("failed to open metastore");

    let blockstore = TranquilBlockStore::open_with_retry(
        BlockStoreConfig {
            data_dir: blockstore_data_dir,
            index_dir: blockstore_index_dir,
            max_file_size: store_cfg.max_blockstore_file_size,
            group_commit: Default::default(),
            shard_count: tranquil_store::blockstore::DEFAULT_SHARD_COUNT,
        },
        tranquil_store::blockstore::OpenRetryPolicy::default(),
    )
    .expect("failed to open blockstore");

    let event_log = EventLog::open(
        EventLogConfig {
            segments_dir,
            pending_bytes_budget: store_cfg.eventlog_pending_bytes_budget,
            max_event_payload: store_cfg.eventlog_max_event_payload,
            max_segment_size: store_cfg.max_eventlog_segment_size,
            ..EventLogConfig::default()
        },
        RealIO::new(),
    )
    .expect("failed to open eventlog");
    let event_log = Arc::new(event_log);

    let bridge = Arc::new(EventLogBridge::new(Arc::clone(&event_log)));

    let was_clean = tranquil_store::consistency::had_clean_shutdown(&data_dir);
    tranquil_store::consistency::remove_clean_shutdown_marker(&data_dir)
        .expect("failed to remove clean shutdown marker");

    let indexes = metastore.partition(Partition::Indexes).clone();
    let event_ops = metastore.event_ops(Arc::clone(&bridge));
    let recovered = event_ops
        .recover_metastore_mutations(&indexes)
        .expect("metastore crash recovery failed");
    if recovered > 0 {
        tracing::info!(recovered, "replayed metastore mutations from eventlog");
    }

    let skip_check = std::env::var("TRANQUIL_SKIP_CONSISTENCY_CHECK").is_ok_and(|v| v == "1");
    if (!was_clean || recovered > 0) && !skip_check {
        let report = tranquil_store::consistency::verify_store_consistency(
            &blockstore,
            &metastore,
            &event_log,
        );
        report.log_findings();

        if report.has_repairable_issues() {
            let repair = tranquil_store::consistency::repair_known_issues(&blockstore, &report);
            if repair.orphan_files_removed > 0 {
                tracing::info!(
                    removed = repair.orphan_files_removed,
                    "repaired orphan data files"
                );
            }
            if repair.orphan_hints_removed > 0 {
                tracing::info!(
                    removed = repair.orphan_hints_removed,
                    "repaired orphan hint files"
                );
            }
            if repair.phantom_index_entries_purged > 0 {
                tracing::info!(
                    purged = repair.phantom_index_entries_purged,
                    "purged phantom index entries pointing at missing data files"
                );
            }
            if repair.had_errors() {
                tracing::warn!(errors = repair.repair_errors, "some repairs failed");
            }
        }

        if report.has_unrecoverable_issues() {
            panic!(
                "unrecoverable store inconsistencies detected: {} dangling root CIDs, {} dangling record CIDs, \
                 {} deserialization failures, cursor_ahead={}. \
                 manual intervention required. set TRANQUIL_SKIP_CONSISTENCY_CHECK=1 to bypass.",
                report.dangling_root_cids.len(),
                report.dangling_record_cids.len(),
                report.deserialization_failures,
                report.cursor_ahead_of_eventlog,
            );
        }
    }

    if std::env::var("TRANQUIL_PURGE_ORPHAN_REPOS").is_ok_and(|v| v == "1") {
        match metastore
            .repo_ops()
            .purge_orphan_repos(metastore.database())
        {
            Ok(0) => tracing::info!("orphan repo purge: no orphans found"),
            Ok(n) => tracing::info!(purged = n, "orphan repo purge: removed orphan repo_meta"),
            Err(e) => tracing::error!(error = %e, "orphan repo purge failed"),
        }
    }

    migrate_delegation_preset_scopes(&metastore);
    migrate_app_password_scopes(&metastore);

    let notifier = bridge.notifier();
    let signal_db = metastore.database().clone();
    let signal_ks = metastore.signal_keyspace();

    let pool = Arc::new(HandlerPool::spawn::<RealIO>(
        metastore,
        bridge,
        Some(blockstore.clone()),
        store_cfg.handler_threads,
    ));

    tokio::spawn({
        let pool = Arc::clone(&pool);
        let shutdown_event_log = Arc::clone(&event_log);
        let shutdown_data_dir = data_dir.clone();
        async move {
            shutdown.cancelled().await;
            pool.close().await;
            if let Err(e) = shutdown_event_log.shutdown() {
                tracing::warn!(error = %e, "eventlog shutdown failed");
            }
            if let Err(e) =
                tranquil_store::consistency::write_clean_shutdown_marker(&shutdown_data_dir)
            {
                tracing::warn!(error = %e, "failed to write clean shutdown marker");
            }
        }
    });

    let client = MetastoreClient::<RealIO>::new(pool, Arc::clone(&event_log));

    tracing::info!(data_dir = %store_cfg.data_dir, "tranquil-store data directory");

    let repos = Repositories {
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
    };

    let signal_provider: Arc<dyn tranquil_pds::comms::SignalStoreProvider> = Arc::new(
        tranquil_signal::fjall_store::FjallSignalStoreProvider::new(signal_db, signal_ks),
    );

    let eventlog_segments_dir = event_log.segments_dir().to_path_buf();

    TranquilStoreWiring {
        blockstore,
        signal_provider,
        repos,
        segments_dir: eventlog_segments_dir,
    }
}
