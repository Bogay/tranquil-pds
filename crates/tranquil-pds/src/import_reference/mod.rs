pub mod reader;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cid::Cid;
use futures::stream::{self, StreamExt, TryStreamExt};
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use tranquil_db_traits::BlobStorageFuture;
use tranquil_db_traits::{
    AppPasswordCreate, AppPasswordPrivilege, CommsChannel, CreatePasswordAccountInput,
    EncryptedKemKey, ImportBlock, ImportRecord, SequenceNumber,
};
use tranquil_types::{CidLink, Did, InviteCode};

use crate::state::AppState;
use reader::{
    AccountDb, AccountRejection, ActorRow, ActorStore, BlobRow, GrantedUses, RejectedAccount,
    RejectedInviteCode, scan_actor_store,
};

pub const ACCOUNTS_MARKER_KEY: &str = "import_reference.accounts";

#[derive(Debug, Error)]
pub enum ImportRunError {
    #[error("config error: {0}")]
    LoadConfig(#[from] tranquil_config::ConfigFileError),
    #[error("config failed validation: {0}")]
    ConfigInvalid(#[from] tranquil_config::ConfigError),
    #[error("configured hostname {0} can't possibly be `did:web` service DID")]
    BadServiceDid(String),
    #[error("ref-source read error: {0}")]
    Source(#[from] reader::ReaderError),
    #[error("ref env rejected: {0}")]
    Env(#[from] EnvError),
    #[error(
        "the admin DID {0} that you want isn't actually in the account list that are gonna be imported. Gotta actually be on this PDS to be admin"
    )]
    AdminNotInExport(Did),
    #[error("the account that has to be imported first ({did}) actually has a broken actor store")]
    FirstStoreBroken {
        did: Did,
        #[source]
        source: reader::ReaderError,
    },
    #[error("{what} failed: {source}")]
    Sink {
        what: Cow<'static, str>,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("firehose log isn't empty. Please use a fresh instance to migrate into")]
    LogNotEmpty,
    #[error("looks like an earlier import got cut mid-way. Please start over from a fresh shot")]
    StoppedPartway,
    #[error("blob source dir wasn't found. Please pass --ref-blob-dir explicitly")]
    BlobDirUnknown,
    #[error(
        "we couldn't import any accounts, even though we detected firehose seq of {0}! Fix the rejected accounts and start again on a fresh instance"
    )]
    AnchorNeverWritten(SequenceNumber),
}

fn sink(
    what: impl Into<Cow<'static, str>>,
    e: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> ImportRunError {
    ImportRunError::Sink {
        what: what.into(),
        source: e.into(),
    }
}

macro_rules! try_sink {
    ($what:expr, $fut:expr) => {
        $fut.await.map_err(|e| sink($what, e))?
    };
}

fn print_account_rejection(rejection: &RejectedAccount) {
    let RejectedAccount { did, reason } = rejection;
    eprintln!("rejection scope=account did={did} reason={reason}");
}

fn print_invite_rejection(rejection: &RejectedInviteCode) {
    let RejectedInviteCode { code, reason } = rejection;
    println!("warning: invite code {code} {reason} and was skipped");
}

#[derive(Default)]
struct InviteDecisions {
    decided: BTreeSet<InviteCode>,
    overflowed: BTreeSet<InviteCode>,
}

fn warn_overflow(code: &InviteCode) {
    println!(
        "warning: invite code {code} has a granted-uses overflow (ie. some incorrect number) and was skipped"
    );
}

fn seed_invite_uses(
    granted: Option<GrantedUses>,
    replayed_uses: usize,
    skipped_uses: usize,
) -> Option<GrantedUses> {
    match granted {
        Some(granted) => Some(granted.saturating_sub_count(skipped_uses)),
        None => GrantedUses::ZERO.checked_add_count(replayed_uses),
    }
}

async fn replay_invite_use(
    pass: ImportPass<'_>,
    group_sizes: &BTreeMap<&InviteCode, usize>,
    skipped_code: Option<&InviteCode>,
    created_codes: &mut BTreeSet<InviteCode>,
    decisions: &mut InviteDecisions,
    did_key: &Did,
    creator: Option<uuid::Uuid>,
) -> Result<Option<InviteCode>, ImportRunError> {
    let ImportPass {
        state,
        service_did,
        account_db,
        ..
    } = pass;
    let codes = account_db.invite_uses_by_did.get(did_key);
    let Some(code) = codes.and_then(|codes| codes.first()) else {
        return Ok(None);
    };
    if let Some(codes) = codes
        && codes.len() > 1
    {
        println!(
            "warning: account {did_key} used {} invite codes and we're only gonna save the first one bc who cares, kinda an incorrect state to be in in the first place",
            codes.len()
        );
    }
    let Some(creator) = creator else {
        println!(
            "warning: so we gotta tie an invite code to an admin and we don't yet have any admins saved in the import, so usage of the invite {code} by {did_key} is skipped"
        );
        return Ok(None);
    };
    let rejected_codes = &account_db.rejected_codes;
    if let Some(rejected) = rejected_codes.iter().find(|r| &r.code == code) {
        print_invite_rejection(rejected);
        return Ok(None);
    }
    if decisions.overflowed.contains(code) {
        warn_overflow(code);
        return Ok(None);
    }
    if !decisions.decided.insert(code.clone()) {
        return Ok(created_codes.contains(code).then(|| code.clone()));
    }
    let code_row = account_db.invite_codes.iter().find(|row| &row.code == code);
    let for_account = code_row
        .and_then(|row| row.for_account.clone())
        .unwrap_or_else(|| service_did.clone());
    let use_count = seed_invite_uses(
        code_row.map(|row| row.granted),
        group_sizes.get(code).copied().unwrap_or(0),
        usize::from(skipped_code == Some(code)),
    );
    match use_count {
        None => {
            warn_overflow(code);
            decisions.overflowed.insert(code.clone());
            Ok(None)
        }
        Some(count) => {
            Ok(
                ensure_invite_code(state, created_codes, code, count, creator, &for_account)
                    .await?
                    .then(|| code.clone()),
            )
        }
    }
}

async fn ensure_invite_code(
    state: &AppState,
    created_codes: &mut BTreeSet<InviteCode>,
    code: &InviteCode,
    granted: GrantedUses,
    creator: uuid::Uuid,
    for_account: &Did,
) -> Result<bool, ImportRunError> {
    if created_codes.contains(code) {
        return Ok(true);
    }
    let created = try_sink!(
        "create_invite_code",
        state
            .repos
            .infra
            .create_invite_code(code, granted.as_i32(), creator, for_account)
    );
    if created {
        created_codes.insert(code.clone());
    } else {
        println!("warning: invite code {code} is already saved");
    }
    Ok(created)
}

#[derive(Debug, Error)]
pub enum EnvError {
    #[error("can't read {path}: {source}")]
    Unreadable {
        path: PathBuf,
        #[source]
        source: dotenvy::Error,
    },
    #[error("{key} {found} isn't what we expected, which is {expected}")]
    Disagree {
        key: &'static str,
        found: String,
        expected: String,
    },
    #[error("{key} isn't present on the ref environment")]
    Missing { key: &'static str },
    #[error(
        "PDS_BLOBSTORE_S3_BUCKET is set: S3 ref blob sources aren't supported yet, please let us know if you actually want that"
    )]
    S3Unsupported,
}

fn preflight_env(env_path: &Path, hostname: &str, service_did: &Did) -> Result<(), ImportRunError> {
    let env: BTreeMap<String, String> = dotenvy::from_path_iter(env_path)
        .and_then(|entries| entries.collect::<Result<_, _>>())
        .map_err(|source| EnvError::Unreadable {
            path: env_path.to_owned(),
            source,
        })?;
    [
        ("PDS_HOSTNAME", hostname.to_owned()),
        ("PDS_SERVICE_DID", service_did.as_str().to_owned()),
    ]
    .into_iter()
    .try_for_each(|(key, expected)| match env.get(key).map(String::as_str) {
        Some(value) if value == expected => Ok(()),
        Some(found) => Err(ImportRunError::from(EnvError::Disagree {
            key,
            found: found.to_owned(),
            expected,
        })),
        None => Err(ImportRunError::from(EnvError::Missing { key })),
    })?;
    let s3_bucket = env.get("PDS_BLOBSTORE_S3_BUCKET");
    if s3_bucket.is_some_and(|bucket| !bucket.is_empty()) {
        return Err(ImportRunError::from(EnvError::S3Unsupported));
    }
    let plc_key = env.get("PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX");
    if let Some(ref_key) = plc_key.filter(|key| !key.is_empty()) {
        let same_key = tranquil_config::get()
            .secrets
            .plc_legacy_rotation_key
            .as_ref()
            .is_some_and(|legacy| {
                hex::decode(ref_key.trim()).is_ok_and(|bytes| {
                    bytes.as_slice() == legacy.signing_key().to_bytes().as_slice()
                })
            });
        if !same_key {
            eprintln!(
                "warning: secrets.plc_legacy_rotation_key (PLC_LEGACY_ROTATION_KEY) is unset or differs from the reference PDS environment's PDS_PLC_ROTATION_KEY_K256_PRIVATE_KEY_HEX. This humble Tranquil PDS can't sign PLC operations for imported accounts until it matches"
            );
        }
    }
    Ok(())
}

async fn import_account(
    pass: ImportPass<'_>,
    row: &ActorRow,
    store: ActorStore,
    invite_code: Option<InviteCode>,
) -> Result<AccountCounts, ImportRunError> {
    let ImportPass {
        state, account_db, ..
    } = pass;
    let did = &row.did;
    let credentials = account_db.creds_by_did.get(did);
    let app_passwords = account_db
        .app_pws_by_did
        .get(did)
        .map_or(&[][..], |rows| rows.as_slice());
    let ActorStore {
        repo_root_cid,
        repo_rev,
        blocks,
        records,
        blobs,
        record_blobs,
        prefs,
        signing_key,
        kem_key,
        ..
    } = store;
    let encrypted_key_bytes = crate::config::encrypt_key(&signing_key.to_bytes())
        .map_err(|e| sink("key encryption", e))?;
    let encrypted_kem_key = kem_key
        .map(|kem_key| {
            crate::config::encrypt_key(&kem_key.to_bytes()).map_err(|e| sink("key encryption", e))
        })
        .transpose()?
        .map(|key_bytes| EncryptedKemKey {
            key_bytes,
            encryption_version: crate::config::ENCRYPTION_VERSION,
        });

    let input = CreatePasswordAccountInput {
        handle: row.handle.clone(),
        email: credentials.and_then(|cred| cred.email.as_ref().map(|a| a.as_str().to_owned())),
        did: did.clone(),
        password_hash: credentials.and_then(|cred| cred.scrypt.clone()),
        preferred_comms_channel: CommsChannel::Email,
        discord_username: None,
        telegram_username: None,
        signal_username: None,
        deactivated_at: row.deactivated_at,
        inbound_migration: true,
        encrypted_key_bytes,
        encryption_version: crate::config::ENCRYPTION_VERSION,
        reserved_key_id: None,
        reserved_kem_key: None,
        commit_cid: CidLink::from(&repo_root_cid),
        repo_rev: repo_rev.clone(),
        genesis_block_cids: Vec::new(),
        invite_code,
        birthdate_pref: None,
        kem_key: encrypted_kem_key,
    };
    let user = &state.repos.user;
    let user_id = try_sink!(
        format!("create_password_account failed for {did} {}", row.handle),
        user.create_password_account(&input)
    )
    .user_id;

    if credentials.is_some_and(|cred| cred.email_confirmed) {
        try_sink!("set_email_verified", user.set_email_verified(user_id, true));
    }
    if credentials.is_some_and(|cred| cred.invites_disabled) {
        try_sink!("set_invites_disabled", user.set_invites_disabled(did, true));
    }
    if let Some(takedown_ref) = row.takedown_ref.as_deref() {
        try_sink!(
            "set_user_takedown",
            user.set_user_takedown(did, Some(takedown_ref))
        );
    }
    if let Some(delete_after) = row.delete_after {
        try_sink!(
            "set_delete_after",
            user.set_delete_after(did, Some(delete_after))
        );
    }

    let walk = walk_blocks(&blocks, &repo_root_cid);
    let import_blocks: Vec<ImportBlock> = blocks
        .into_iter()
        .map(|block| ImportBlock {
            cid_bytes: block.cid.to_bytes(),
            data: block.content,
        })
        .collect();
    let blob_refs: HashMap<(&str, &str), Vec<CidLink>> = record_blobs
        .iter()
        .filter_map(|(blob_cid, uri)| {
            uri.collection()
                .zip(uri.rkey())
                .map(|key| (key, blob_cid.clone()))
        })
        .fold(HashMap::new(), |mut refs, ((collection, rkey), cid)| {
            refs.entry((collection, rkey)).or_default().push(cid);
            refs
        });
    let import_records: Vec<ImportRecord> = records
        .iter()
        .map(|record| {
            let key = (record.collection.as_str(), record.rkey.as_str());
            ImportRecord {
                collection: record.collection.clone(),
                rkey: record.rkey.clone(),
                record_cid: record.cid.clone(),
                blob_cids: blob_refs.get(&key).cloned().unwrap_or_default(),
            }
        })
        .collect();
    let record_count = import_records.len();
    let repo = &state.repos.repo;
    try_sink!(
        format!("import_repo_data failed for {did}"),
        repo.import_repo_data(user_id, import_blocks, import_records, None)
    );
    stream::iter(
        records
            .iter()
            .filter(|record| record.takedown_ref.is_some()),
    )
    .then(|record| repo.set_record_takedown(&record.cid, record.takedown_ref.as_deref()))
    .map_err(|e| sink("set_record_takedown", e))
    .try_for_each(|_| std::future::ready(Ok(())))
    .await?;
    try_sink!(
        "update_repo_root",
        repo.update_repo_root(user_id, &CidLink::from(&repo_root_cid), &repo_rev)
    );

    try_sink!(
        "insert_user_blocks",
        repo.insert_user_blocks(user_id, &walk.block_cids, &repo_rev)
    );
    if !walk.is_complete() {
        warn!(
            did = did.as_str(),
            unreadable = walk.unreadable,
            "when going through this repo we found un-readable blocks"
        );
    }

    let (blobs_in, blobs_out) = stream::iter(&blobs)
        .then(|blob| import_one_blob(pass, did, blob))
        .try_fold((0usize, 0usize), |(imported, skipped), stored| async move {
            Ok(if stored {
                (imported + 1, skipped)
            } else {
                (imported, skipped + 1)
            })
        })
        .await?;

    stream::iter(prefs)
        .then(|(name, value)| async move {
            state
                .repos
                .infra
                .upsert_account_preference(user_id, &name, value)
                .await
        })
        .map_err(|e| sink("upsert_account_preference", e))
        .try_for_each(|_| std::future::ready(Ok(())))
        .await?;
    stream::iter(app_passwords)
        .then(|password| {
            let input = AppPasswordCreate {
                user_id,
                name: password.name.clone(),
                password_hash: password.scrypt.clone(),
                privilege: if password.privileged {
                    AppPasswordPrivilege::Privileged
                } else {
                    AppPasswordPrivilege::Standard
                },
                scopes: None,
                created_by_controller_did: None,
            };
            async move { state.repos.session.create_app_password(&input).await }
        })
        .map_err(|e| sink("create_app_password", e))
        .try_for_each(|_| std::future::ready(Ok(())))
        .await?;
    try_sink!(
        "insert_identity_event",
        state
            .repos
            .repo
            .insert_identity_event(did, Some(&row.handle))
    );
    Ok(AccountCounts {
        records: record_count,
        blobs: blobs_in,
        blob_skips: blobs_out,
    })
}

async fn vet_blob(
    blob_dir: &Path,
    did: &Did,
    blob: &BlobRow,
    error_on_blob_issues: bool,
) -> Result<Option<(Vec<u8>, bool)>, ImportRunError> {
    let skipped = |what: &str| {
        println!("warning: account {did}: skipping {what} {}", blob.cid);
    };
    if blob.is_temp {
        skipped("temp blob");
        return Ok(None);
    }
    let read = try_sink!(
        "spawn_blocking read_blob_file",
        tokio::task::spawn_blocking({
            let blob_dir = blob_dir.to_path_buf();
            let did = did.clone();
            let cid = blob.cid.clone();
            move || reader::read_blob_file(&blob_dir, &did, &cid)
        })
    );
    match read {
        Ok(Some(hit)) => Ok(Some(hit)),
        Ok(None) if error_on_blob_issues => Err(reader::invalid(
            "blob row exists couldn't actually find the blob file itself",
            blob.cid.as_str(),
        )
        .into()),
        Ok(None) => {
            skipped("blob is empty on da disk");
            Ok(None)
        }
        Err(e) if error_on_blob_issues => Err(e.into()),
        Err(e) => {
            skipped(&e.to_string());
            Ok(None)
        }
    }
}

async fn import_one_blob(
    pass: ImportPass<'_>,
    did: &Did,
    blob: &BlobRow,
) -> Result<bool, ImportRunError> {
    let Some((bytes, quarantined)) =
        vet_blob(pass.blob_dir, did, blob, pass.error_on_blob_issues).await?
    else {
        return Ok(false);
    };
    let key = blob.cid.as_str().to_owned();
    let store_bytes: BlobStorageFuture<'_> = Box::pin(async {
        pass.state
            .blob_store
            .put(&key, &bytes)
            .await
            .map_err(|e| e.to_string())
    });
    try_sink!(
        "upsert_blob",
        pass.state.repos.blob.upsert_blob(
            &blob.cid,
            &blob.mime_type,
            i64::try_from(bytes.len()).unwrap_or(i64::MAX),
            &key,
            store_bytes,
        )
    );
    if blob.takedown_ref.is_some() || quarantined {
        let takedown_ref = blob
            .takedown_ref
            .as_deref()
            .unwrap_or("quarantined in the ref like this is covid or smth");
        try_sink!(
            "update_blob_takedown",
            pass.state
                .repos
                .blob
                .update_blob_takedown(&blob.cid, Some(takedown_ref))
        );
    }
    Ok(true)
}

fn walk_blocks(blocks: &[reader::BlockRow], root: &Cid) -> crate::repo_ops::RepoWalk {
    let by_cid: HashMap<&Cid, &[u8]> = blocks
        .iter()
        .map(|block| (&block.cid, block.content.as_slice()))
        .collect();
    walk_from(root, &by_cid, &mut HashSet::new())
}

fn walk_from(
    cid: &Cid,
    by_cid: &HashMap<&Cid, &[u8]>,
    visited: &mut HashSet<Cid>,
) -> crate::repo_ops::RepoWalk {
    if !visited.insert(*cid) {
        return crate::repo_ops::RepoWalk::default();
    }
    let mut children = Vec::new();
    if let Some(bytes) = by_cid.get(cid) {
        crate::repo_ops::push_block_children(bytes, &mut children);
    }
    children
        .iter()
        .map(|child| walk_from(child, by_cid, visited))
        .fold(
            crate::repo_ops::RepoWalk {
                block_cids: vec![cid.to_bytes()],
                unreadable: usize::from(by_cid.get(cid).is_none()),
            },
            |mut walk, part| {
                walk.block_cids.extend(part.block_cids);
                walk.unreadable += part.unreadable;
                walk
            },
        )
}

#[derive(Default)]
struct PassTotals {
    imported: usize,
    records: usize,
    blobs: usize,
    blob_skips: usize,
    codes_imported: usize,
    codes_skipped: usize,
}

impl PassTotals {
    fn tally(mut self, counts: AccountCounts) -> Self {
        self.imported += 1;
        self.records += counts.records;
        self.blobs += counts.blobs;
        self.blob_skips += counts.blob_skips;
        self
    }
}

const UNIT: usize = 64 * 1024 * 1024;
const SCAN_WIDTH: usize = 32;
const BUDGET: usize = 16;

struct PlannedScan {
    row: ActorRow,
    bytes: usize,
    space_rows: i64,
    pending_did_op: bool,
}

struct PlannedAccount {
    row: ActorRow,
    bytes: usize,
}

#[derive(Clone, Copy)]
enum PlanDepth<'a> {
    Shallow,
    Deep {
        blob_dir: &'a Path,
        error_on_blob_issues: bool,
    },
}

#[derive(Clone, Copy)]
struct ImportPass<'a> {
    state: &'a AppState,
    ref_dir: &'a Path,
    blob_dir: &'a Path,
    service_did: &'a Did,
    account_db: &'a AccountDb,
    error_on_blob_issues: bool,
}

struct AccountCounts {
    records: usize,
    blobs: usize,
    blob_skips: usize,
}

async fn accounts_pass(
    pass: ImportPass<'_>,
    accounts: &BTreeMap<Did, PlannedAccount>,
    admin: &Did,
) -> Result<usize, ImportRunError> {
    let mut created_codes: BTreeSet<InviteCode> = BTreeSet::new();
    let ImportPass {
        state,
        service_did,
        account_db,
        ..
    } = pass;
    let mut ordered: Vec<(&Did, &PlannedAccount)> = accounts.iter().collect();
    ordered.sort_by_key(|(did, _)| *admin != **did);
    let mut totals = PassTotals::default();
    let uses = &account_db.invite_uses_by_did;
    let first_creator = try_sink!(
        "get_any_admin_user_id",
        state.repos.user.get_any_admin_user_id()
    );
    let first_did = ordered.first().map(|(did, _)| (*did).clone());

    // Ok this isn't my finest work but it's fine as far as we can record the inverse of how the ref records invites
    let group_sizes: BTreeMap<&InviteCode, usize> = ordered
        .iter()
        .filter(|(did, _)| first_creator.is_some() || first_did.as_ref() != Some(*did))
        .filter_map(|(did, _)| uses.get(*did).and_then(|c| c.first()))
        .fold(BTreeMap::new(), |mut sizes, code| {
            *sizes.entry(code).or_insert(0) += 1;
            sizes
        });
    let skipped_code = first_did
        .as_ref()
        .filter(|_| first_creator.is_none())
        .and_then(|did| uses.get(did).and_then(|codes| codes.first()));
    if let Some((did_key, planned)) = ordered.first().copied() {
        let mut decisions = InviteDecisions::default();
        let invite_code = replay_invite_use(
            pass,
            &group_sizes,
            skipped_code,
            &mut created_codes,
            &mut decisions,
            did_key,
            first_creator,
        )
        .await?;
        let store = try_sink!(
            "read_actor_store",
            reader::read_actor_store(pass.ref_dir, &planned.row.did)
        );
        totals = totals.tally(import_account(pass, &planned.row, store, invite_code).await?);
        if admin == did_key {
            try_sink!(
                "set_admin_status",
                state.repos.user.set_admin_status(did_key, true)
            );
        }
    }

    let creator = try_sink!("get_id_by_did", state.repos.user.get_id_by_did(admin));
    let rest: &[(&Did, &PlannedAccount)] = ordered.get(1..).unwrap_or(&[]);
    let (attribution, _, created_codes) = stream::iter(rest)
        .map(Ok::<_, ImportRunError>)
        .try_fold(
            (BTreeMap::new(), InviteDecisions::default(), created_codes),
            |(mut attribution, mut decisions, mut created_codes), (did_key, _)| {
                let group_sizes = &group_sizes;
                async move {
                    if let Some(code) = replay_invite_use(
                        pass,
                        group_sizes,
                        skipped_code,
                        &mut created_codes,
                        &mut decisions,
                        did_key,
                        creator,
                    )
                    .await?
                    {
                        attribution.insert((*did_key).clone(), code);
                    }
                    Ok((attribution, decisions, created_codes))
                }
            },
        )
        .await?;

    let budget = Arc::new(Semaphore::new(BUDGET));
    let outcomes: Vec<Result<AccountCounts, RejectedAccount>> =
        stream::iter(rest.iter().map(|(did_key, planned)| {
            let units = planned.bytes.div_ceil(UNIT).clamp(1, BUDGET) as u32;
            ((*did_key).clone(), planned.row.clone(), units)
        }))
        .map(|(did, row, units)| {
            let invite_code = attribution.get(&did).cloned();
            let budget = Arc::clone(&budget);
            async move {
                let _permit = try_sink!("import budget", budget.acquire_many_owned(units));
                match reader::read_actor_store(pass.ref_dir, &row.did).await {
                    Ok(store) => import_account(pass, &row, store, invite_code).await.map(Ok),
                    Err(source) => Ok(Err(RejectedAccount {
                        did,
                        reason: AccountRejection::Store(source),
                    })),
                }
            }
        })
        .buffer_unordered(rest.len().max(1))
        .try_collect()
        .await?;
    let mut rejected = Vec::new();
    let imported: Vec<AccountCounts> = outcomes
        .into_iter()
        .filter_map(|outcome| match outcome {
            Ok(counts) => Some(counts),
            Err(rejection) => {
                rejected.push(rejection);
                None
            }
        })
        .collect();
    rejected.sort_unstable_by(|a, b| a.did.cmp(&b.did));
    rejected.iter().for_each(print_account_rejection);
    totals = imported.into_iter().fold(totals, PassTotals::tally);
    try_sink!(
        "assign_pending_sequences",
        stream::iter(std::iter::repeat(()))
            .then(|()| state.repos.repo.assign_pending_sequences())
            .try_take_while(|assigned| std::future::ready(Ok(*assigned > 0)))
            .try_for_each(|_| std::future::ready(Ok(())))
    );

    let (totals, _) = stream::iter(&account_db.invite_codes)
        .map(Ok::<_, ImportRunError>)
        .try_fold(
            (totals, created_codes),
            |(mut totals, mut created_codes), row| async move {
                let code = &row.code;
                let existed = created_codes.contains(code);
                let for_account = row.for_account.clone().unwrap_or(service_did.clone());
                let granted = row
                    .granted
                    .saturating_sub_count(usize::from(skipped_code == Some(code)));
                let created = existed
                    || match creator {
                        Some(creator) => {
                            ensure_invite_code(
                                state,
                                &mut created_codes,
                                code,
                                granted,
                                creator,
                                &for_account,
                            )
                            .await?
                        }
                        None => {
                            println!("warning: couldn't create invite code {code} because the admin {admin} wasn't imported");
                            false
                        }
                    };
                if !created {
                    totals.codes_skipped += 1;
                } else {
                    totals.codes_imported += 1;
                }
                if row.disabled {
                    try_sink!(
                        "disable_invite_codes_by_code",
                        state
                            .repos
                            .infra
                            .disable_invite_codes_by_code(std::slice::from_ref(code))
                    );
                }
                Ok((totals, created_codes))
            },
        )
        .await?;
    println!(
        "accounts: imported={} records={} blobs_imported={} blobs_skipped={}",
        totals.imported, totals.records, totals.blobs, totals.blob_skips
    );
    println!(
        "invite codes: imported={} skipped={}",
        totals.codes_imported, totals.codes_skipped
    );
    Ok(rejected.len())
}

async fn plan_accounts(
    ref_dir: &Path,
    account_db: &AccountDb,
    admin: &Did,
    depth: PlanDepth<'_>,
) -> Result<(BTreeMap<Did, PlannedAccount>, Vec<RejectedAccount>), ImportRunError> {
    let outcomes: Vec<Result<PlannedScan, RejectedAccount>> = stream::iter(&account_db.actors)
        .map(|row| async move {
            match depth {
                PlanDepth::Deep {
                    blob_dir,
                    error_on_blob_issues,
                } => match reader::read_actor_store(ref_dir, &row.did).await {
                    Err(source) => Ok(Err(RejectedAccount {
                        did: row.did.clone(),
                        reason: AccountRejection::Store(source),
                    })),
                    Ok(store) => stream::iter(&store.blobs)
                        .then(|blob| vet_blob(blob_dir, &row.did, blob, error_on_blob_issues))
                        .try_for_each(|_| std::future::ready(Ok(())))
                        .await
                        .map(|()| {
                            Ok(PlannedScan {
                                row: row.clone(),
                                bytes: store.blocks.iter().map(|b| b.content.len()).sum(),
                                space_rows: store.space_rows,
                                pending_did_op: store.pending_did_op,
                            })
                        }),
                },
                PlanDepth::Shallow => Ok(scan_actor_store(ref_dir, &row.did)
                    .await
                    .map(|scan| PlannedScan {
                        row: row.clone(),
                        bytes: scan.bytes,
                        space_rows: scan.space_rows,
                        pending_did_op: scan.pending_did_op,
                    })
                    .map_err(|source| RejectedAccount {
                        did: row.did.clone(),
                        reason: AccountRejection::Store(source),
                    })),
            }
        })
        .buffer_unordered(SCAN_WIDTH)
        .collect::<Vec<Result<Result<PlannedScan, RejectedAccount>, ImportRunError>>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>, ImportRunError>>()?;
    let (accounts, mut rejections) = outcomes.into_iter().fold(
        (BTreeMap::new(), Vec::new()),
        |(mut accounts, mut rejections), outcome| {
            match outcome {
                Ok(scan) => {
                    let did = scan.row.did.clone();
                    if scan.space_rows > 0 {
                        println!(
                            "warning: account {did}: not importing {} space-like rows from ref DB",
                            scan.space_rows
                        );
                    }
                    if scan.pending_did_op {
                        println!(
                            "warning: account {did} has an un-published did-op file. Please resolve it with plc.directory after the import if you care to"
                        );
                    }
                    if accounts
                        .insert(
                            did.clone(),
                            PlannedAccount {
                                row: scan.row,
                                bytes: scan.bytes,
                            },
                        )
                        .is_some()
                    {
                        println!(
                            "warning: duplicate actor data for did {did}, deduping to last row"
                        );
                    }
                }
                Err(rejection) => rejections.push(rejection),
            }
            (accounts, rejections)
        },
    );
    rejections.sort_unstable_by(|a, b| a.did.cmp(&b.did));
    rejections.iter().for_each(print_account_rejection);
    let passwordless = accounts
        .values()
        .filter(|planned| {
            account_db
                .creds_by_did
                .get(&planned.row.did)
                .is_none_or(|cred| cred.scrypt.is_none())
        })
        .count();
    if passwordless > 0 {
        println!(
            "warning: {passwordless} accounts haven't got a password in the ref data, and not in a good way (tranquil passkey style). Anyway, adding them thru as passwordless but they're a bit broken"
        );
    }
    println!("planned accounts: {}", accounts.len());
    if !accounts.contains_key(admin) {
        return Err(ImportRunError::AdminNotInExport(admin.clone()));
    }
    if let PlanDepth::Shallow = depth
        && let Err(source) = reader::read_actor_store(ref_dir, admin).await
    {
        return Err(ImportRunError::FirstStoreBroken {
            did: admin.clone(),
            source,
        });
    }
    Ok((accounts, rejections))
}

pub struct ImportSpec<'a> {
    pub ref_dir: &'a Path,
    pub ref_blob_dir: Option<&'a Path>,
    pub ref_env_path: Option<&'a Path>,
    pub admin: &'a Did,
    pub dry_run: bool,
    pub error_on_blob_issues: bool,
}

pub async fn run_import<StateFut>(
    config_path: Option<&PathBuf>,
    make_state: impl FnOnce(CancellationToken) -> StateFut,
    spec: ImportSpec<'_>,
) -> Result<usize, ImportRunError>
where
    StateFut: Future<Output = Result<AppState, Box<dyn std::error::Error + Send + Sync>>>,
{
    let ImportSpec {
        ref_dir,
        ref_blob_dir,
        ref_env_path,
        admin,
        dry_run,
        error_on_blob_issues,
    } = spec;
    let config = tranquil_config::load(config_path)?;
    config.validate(false)?;
    let hostname = config.server.hostname.clone();
    let service_did = Did::new(format!("did:web:{hostname}"))
        .map_err(|_| ImportRunError::BadServiceDid(hostname.clone()))?;
    tranquil_config::init(config);

    let blob_dir = match ref_blob_dir.unwrap_or(&ref_dir.join("blobs")) {
        dir if dir.is_dir() => dir.to_path_buf(),
        _ => return Err(ImportRunError::BlobDirUnknown),
    };
    if let Some(env_path) = ref_env_path {
        preflight_env(env_path, &hostname, &service_did)?;
    }

    let account_db = reader::read_account_db(ref_dir).await?;
    let ref_max = reader::read_max_seq(ref_dir).await?;
    println!("firehose: will continue from last max_seq={ref_max}");
    let mut rejections = account_db.rejected_actors.len() + account_db.rejected_rows.len();
    account_db
        .rejected_actors
        .iter()
        .for_each(print_account_rejection);
    account_db
        .rejected_rows
        .iter()
        .for_each(|row_error| eprintln!("rejection scope=account reason={row_error}"));
    account_db
        .rejected_codes
        .iter()
        .for_each(print_invite_rejection);

    if dry_run {
        let (_, plan_rejections) = plan_accounts(
            ref_dir,
            &account_db,
            admin,
            PlanDepth::Deep {
                blob_dir: &blob_dir,
                error_on_blob_issues,
            },
        )
        .await?;
        return Ok(rejections + plan_rejections.len());
    }

    let shutdown = CancellationToken::new();
    let state = try_sink!("app state init", make_state(shutdown.clone()));
    let outcome: Result<usize, ImportRunError> = async {
        let marker = try_sink!(
            "get_server_config",
            state.repos.infra.get_server_config(ACCOUNTS_MARKER_KEY)
        );
        match marker.as_deref().map(str::parse::<usize>) {
            Some(Ok(count)) => {
                println!(
                    "well the import is already complete! Had already found {count} rejections previously"
                );
                return Ok(count);
            }
            Some(Err(_)) => return Err(ImportRunError::StoppedPartway),
            None if max_seq(&state).await? > SequenceNumber::ZERO => {
                return Err(ImportRunError::LogNotEmpty);
            }
            None => {}
        }
        let depth = if error_on_blob_issues {
            PlanDepth::Deep {
                blob_dir: &blob_dir,
                error_on_blob_issues,
            }
        } else {
            PlanDepth::Shallow
        };
        let (accounts, plan_rejections) = plan_accounts(ref_dir, &account_db, admin, depth).await?;
        rejections += plan_rejections.len();
        try_sink!(
            "continue_seq_after",
            state.repos.repo.continue_seq_after(ref_max)
        );
        try_sink!(
            "upsert_server_config",
            state
                .repos
                .infra
                .upsert_server_config(ACCOUNTS_MARKER_KEY, "started")
        );
        let pass = ImportPass {
            state: &state,
            ref_dir,
            blob_dir: &blob_dir,
            service_did: &service_did,
            account_db: &account_db,
            error_on_blob_issues,
        };
        rejections += accounts_pass(pass, &accounts, admin).await?;
        if max_seq(&state).await? <= ref_max && ref_max > SequenceNumber::ZERO {
            return Err(ImportRunError::AnchorNeverWritten(ref_max));
        }
        try_sink!(
            "upsert_server_config",
            state.repos.infra.upsert_server_config(
                tranquil_db_traits::RECORD_BLOB_REFS_COMPLETE_KEY,
                "1",
            )
        );
        try_sink!(
            "delete_server_config",
            state
                .repos
                .infra
                .delete_server_config(tranquil_db_traits::KEM_KEYS_COMPLETE_KEY)
        );
        try_sink!(
            "upsert_server_config",
            state
                .repos
                .infra
                .upsert_server_config(ACCOUNTS_MARKER_KEY, &rejections.to_string())
        );
        Ok(rejections)
    }
    .await;
    shutdown.cancel();
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    outcome
}

async fn max_seq(state: &AppState) -> Result<SequenceNumber, ImportRunError> {
    state
        .repos
        .repo
        .get_max_seq()
        .await
        .map_err(|e| sink("get_max_seq", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_granted_totals_work_correctly_bc_ref_pds_is_kinda_backwards_from_us() {
        let granted = GrantedUses::from_raw(1).unwrap();
        assert_eq!(seed_invite_uses(Some(granted), 1, 0), Some(granted));
        assert_eq!(
            seed_invite_uses(Some(granted), 0, 1),
            Some(GrantedUses::ZERO)
        );
        assert_eq!(
            seed_invite_uses(Some(GrantedUses::ZERO), 0, 1),
            Some(GrantedUses::ZERO)
        );
    }

    #[test]
    fn seed_codes_correctly_from_observed_use() {
        assert_eq!(seed_invite_uses(None, 3, 1), GrantedUses::from_raw(3));
        assert_eq!(seed_invite_uses(None, 1 << 31, 0), None);
    }
}
