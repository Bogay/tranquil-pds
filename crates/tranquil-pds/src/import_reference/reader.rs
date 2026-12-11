use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use cid::Cid;
use k256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use sqlx::Connection as _;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{query_as, query_scalar};
use thiserror::Error;
use tranquil_db_traits::SequenceNumber;
use tranquil_types::{
    AtUri, CidLink, Did, EmailAddress, Handle, InvalidEmailAddress, InviteCode, MimeType, Nsid,
    PasswordHash, Rkey, TakedownRef, Tid,
};

// Gonna do some pro gamer moves with this
const MAX_SAFE_SEQ: i64 = 9_007_199_254_740_991;

#[derive(Debug, Error)]
pub enum ReaderError {
    #[error("source file unavailable on {path}: {source}")]
    File {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("SQLite errored on {path}: {source}")]
    Sqlite {
        path: PathBuf,
        #[source]
        source: sqlx::Error,
    },
    #[error("invalid {context}: {value}")]
    Invalid {
        context: &'static str,
        value: String,
    },
    #[error("{path} 's Write-Ahead Log is live, please stop the ref PDS beforehand")]
    WalLive { path: PathBuf },
    // Smth is seriously wrong with this PDS in this case, already, as it stands. But by gawd it will not be incorrect on ours.
    #[error("sequence {0} is some ridiculous number outside 1-to-9bazillion")]
    SeqOutOfRange(i64),
}

pub type SqlResult<T> = Result<T, ReaderError>;

pub fn invalid(context: &'static str, value: impl std::fmt::Display) -> ReaderError {
    ReaderError::Invalid {
        context,
        value: value.to_string(),
    }
}

#[derive(Debug, Error)]
pub enum AccountRejection {
    #[error("{0}")]
    Store(#[from] ReaderError),
    #[error("account.email: {source}")]
    Email { source: InvalidEmailAddress },
}

#[derive(Debug)]
pub struct RejectedAccount {
    pub did: Did,
    pub reason: AccountRejection,
}

#[derive(Debug, Error)]
pub enum InviteCodeRejection {
    #[error("has negative availableUses, specifically {0}")]
    NegativeUses(i64),
    #[error("has {0} availableUses, what the")]
    UsesOverflow(i64),
}

#[derive(Debug)]
pub struct RejectedInviteCode {
    pub code: InviteCode,
    pub reason: InviteCodeRejection,
}

fn sha256_matches(cid: &Cid, bytes: &[u8]) -> bool {
    let hash = cid.hash();
    hash.code() == 0x12 && hash.digest() == &Sha256::digest(bytes)[..]
}

async fn connect_read_only(path: &Path) -> SqlResult<SqliteConnection> {
    if std::fs::metadata(format!("{}-wal", path.display())).is_ok_and(|meta| meta.len() > 0) {
        return Err(ReaderError::WalLive {
            path: path.to_owned(),
        });
    }
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    SqliteConnection::connect_with(&options)
        .await
        .map_err(|source| sqlite_err(path, source))
}

fn sqlite_err(path: &Path, source: sqlx::Error) -> ReaderError {
    ReaderError::Sqlite {
        path: path.to_owned(),
        source,
    }
}

async fn fetch_all<
    T: Send + Unpin + 'static + for<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow>,
>(
    conn: &mut SqliteConnection,
    path: &Path,
    sql: &'static str,
) -> SqlResult<Vec<T>> {
    query_as::<_, T>(sql)
        .fetch_all(&mut *conn)
        .await
        .map_err(|source| sqlite_err(path, source))
}

async fn parse_rows<T, U>(
    conn: &mut SqliteConnection,
    path: &Path,
    sql: &'static str,
    parse: impl FnMut(T) -> SqlResult<U> + Send,
) -> SqlResult<Vec<U>>
where
    T: Send + Unpin + 'static + for<'r> sqlx::FromRow<'r, sqlx::sqlite::SqliteRow>,
{
    fetch_all::<T>(conn, path, sql)
        .await?
        .into_iter()
        .map(parse)
        .collect()
}

fn collect_by_did<T, C: Default + Extend<T>>(
    rows: impl Iterator<Item = Result<(Did, T), ReaderError>>,
) -> (BTreeMap<Did, C>, Vec<ReaderError>) {
    rows.fold(
        (BTreeMap::new(), Vec::new()),
        |(mut by_did, mut rejected), row| match row {
            Ok((did, value)) => {
                by_did
                    .entry(did)
                    .or_default()
                    .extend(std::iter::once(value));
                (by_did, rejected)
            }
            Err(source) => {
                rejected.push(source);
                (by_did, rejected)
            }
        },
    )
}

fn datetime(context: &'static str, value: String) -> Result<DateTime<Utc>, ReaderError> {
    DateTime::parse_from_rfc3339(&value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| invalid(context, value))
}

pub fn actor_shard(did: &Did) -> String {
    hex::encode(Sha256::digest(did.as_bytes()))[..2].to_owned()
}

pub fn actor_dir(ref_dir: &Path, did: &Did) -> PathBuf {
    ref_dir
        .join("actors")
        .join(actor_shard(did))
        .join(did.as_str())
}

pub fn read_blob_file(
    blob_dir: &Path,
    did: &Did,
    cid: &CidLink,
) -> Result<Option<(Vec<u8>, bool)>, ReaderError> {
    let max_size = tranquil_config::get().server.max_blob_size;
    let read_at = |root: PathBuf, quarantined: bool| match std::fs::metadata(&root) {
        Ok(meta) if !meta.is_file() => {
            Err(invalid("blob source isn't a regular file", root.display()))
        }
        Ok(meta) if meta.len() > max_size => Err(invalid(
            "blob source is larger than the configured max_blob_size",
            root.display(),
        )),
        Ok(_) => std::fs::read(&root)
            .map_err(|source| ReaderError::File { path: root, source })
            .and_then(|bytes| {
                cid.to_cid()
                    .map(|parsed| sha256_matches(&parsed, &bytes))
                    .unwrap_or(false)
                    .then_some((bytes, quarantined))
                    .ok_or_else(|| invalid("blob file doesn't hash to the given CID", cid.as_str()))
            })
            .map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(ReaderError::File { path: root, source }),
    };
    let cid = cid.as_str();
    let quarantined = blob_dir.join("quarantine").join(did.as_str()).join(cid);
    match read_at(blob_dir.join(did.as_str()).join(cid), false)? {
        Some(hit) => Ok(Some(hit)),
        None => read_at(quarantined, true),
    }
}

#[derive(Debug, Clone)]
pub struct ActorRow {
    pub did: Did,
    pub handle: Handle,
    pub takedown_ref: Option<TakedownRef>,
    pub deactivated_at: Option<DateTime<Utc>>,
    pub delete_after: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct AccountCredentials {
    pub email: Option<EmailAddress>,
    pub scrypt: Option<PasswordHash>,
    pub email_confirmed: bool,
    pub invites_disabled: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantedUses(i32);

impl GrantedUses {
    pub const ZERO: Self = Self(0);

    pub fn from_raw(raw: i64) -> Option<Self> {
        i32::try_from(raw).ok().filter(|uses| *uses >= 0).map(Self)
    }

    pub fn checked_add_count(self, count: usize) -> Option<Self> {
        Some(Self(self.0.checked_add(i32::try_from(count).ok()?)?))
    }

    pub fn saturating_sub_count(self, count: usize) -> Self {
        Self(
            self.0
                .saturating_sub(i32::try_from(count).unwrap_or(i32::MAX))
                .max(0),
        )
    }

    pub fn as_i32(self) -> i32 {
        self.0
    }
}

#[derive(Debug, Clone)]
pub struct InviteCodeRow {
    pub code: InviteCode,
    pub granted: GrantedUses,
    pub disabled: bool,
    pub for_account: Option<Did>,
}

pub struct AccountDb {
    pub actors: Vec<ActorRow>,
    pub rejected_actors: Vec<RejectedAccount>,
    pub rejected_rows: Vec<ReaderError>,
    pub creds_by_did: BTreeMap<Did, AccountCredentials>,
    pub app_pws_by_did: BTreeMap<Did, Vec<AppPasswordRow>>,
    pub invite_codes: Vec<InviteCodeRow>,
    pub rejected_codes: Vec<RejectedInviteCode>,
    pub invite_uses_by_did: BTreeMap<Did, BTreeSet<InviteCode>>,
}

#[derive(Debug, Clone)]
pub struct AppPasswordRow {
    pub name: String,
    pub scrypt: PasswordHash,
    pub privileged: bool,
}

pub async fn read_account_db(ref_dir: &Path) -> SqlResult<AccountDb> {
    let path = ref_dir.join("account.sqlite");
    let mut conn = connect_read_only(&path).await?;
    let raw_actors = fetch_all::<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    )>(
        &mut conn,
        &path,
        "SELECT did, handle, takedownRef, deactivatedAt, deleteAfter FROM actor",
    )
    .await?;
    let (mut actors, mut rejected_actors, actor_rejected_rows) = raw_actors.into_iter().fold(
        (Vec::new(), Vec::new(), Vec::new()),
        |(mut actors, mut rejected_actors, mut actor_rejected_rows),
         (did, handle, takedown_ref, deactivated, delete_after)| {
            let did = match Did::new(did) {
                Ok(did) => did,
                Err(source) => {
                    actor_rejected_rows.push(invalid("actor.did", source));
                    return (actors, rejected_actors, actor_rejected_rows);
                }
            };
            let parsed = (|| {
                Ok::<_, ReaderError>((
                    Handle::new(handle.ok_or_else(|| invalid("actor.handle", "missing"))?)
                        .map_err(|e| invalid("actor.handle", e))?,
                    takedown_ref.map(TakedownRef::new),
                    deactivated
                        .map(|v| datetime("actor.deactivatedAt", v))
                        .transpose()?,
                    delete_after
                        .map(|v| datetime("actor.deleteAfter", v))
                        .transpose()?,
                ))
            })();
            match parsed {
                Ok((handle, takedown_ref, deactivated_at, delete_after)) => {
                    actors.push(ActorRow {
                        did,
                        handle,
                        takedown_ref,
                        deactivated_at,
                        delete_after,
                    });
                }
                Err(reason) => rejected_actors.push(RejectedAccount {
                    did,
                    reason: AccountRejection::Store(reason),
                }),
            }
            (actors, rejected_actors, actor_rejected_rows)
        },
    );

    let (creds_by_did, email_rejected, account_rejected_rows) =
        fetch_all::<(String, Option<String>, Option<String>, i64, i64)>(
            &mut conn,
            &path,
            "SELECT did, email, passwordScrypt, emailConfirmedAt IS NOT NULL, invitesDisabled != 0 FROM account",
        )
        .await?
        .into_iter()
        .fold(
            (BTreeMap::new(), Vec::new(), Vec::new()),
            |(mut by_did, mut email_rejected, mut rows),
             (did, email, scrypt, email_confirmed, invites_disabled)| {
                match Did::new(did) {
                    Ok(did) => match email.map(EmailAddress::new).transpose() {
                        Ok(email) => {
                            by_did.insert(
                                did,
                                AccountCredentials {
                                    email,
                                    scrypt: scrypt.map(PasswordHash::new),
                                    email_confirmed: email_confirmed != 0,
                                    invites_disabled: invites_disabled != 0,
                                },
                            );
                        }
                        Err(source) => email_rejected.push(RejectedAccount {
                            did,
                            reason: AccountRejection::Email { source },
                        }),
                    },
                    Err(source) => rows.push(invalid("account.did", source)),
                }
                (by_did, email_rejected, rows)
            },
        );
    actors.retain(|actor| {
        !email_rejected
            .iter()
            .any(|rejected| rejected.did == actor.did)
    });
    rejected_actors.extend(email_rejected);

    let (app_pws_by_did, app_password_rejected_rows) = collect_by_did(
        fetch_all::<(String, String, String, i64)>(
            &mut conn,
            &path,
            "SELECT did, name, passwordScrypt, privileged != 0 FROM app_password",
        )
        .await?
        .into_iter()
        .map(|(did, name, scrypt, privileged)| {
            Did::new(did)
                .map(|did| {
                    (
                        did,
                        AppPasswordRow {
                            name,
                            scrypt: PasswordHash::new(scrypt),
                            privileged: privileged != 0,
                        },
                    )
                })
                .map_err(|source| invalid("app_password.did", source))
        }),
    );

    let (invite_codes, rejected_codes) = fetch_all::<(String, i64, i64, String)>(
        &mut conn,
        &path,
        "SELECT code, availableUses, COALESCE(disabled, 0) != 0, forAccount FROM invite_code",
    )
    .await?
    .into_iter()
    .fold(
        (Vec::new(), Vec::new()),
        |(mut codes, mut rejected), (code, uses, disabled, for_account)| {
            match GrantedUses::from_raw(uses) {
                Some(uses) => codes.push(InviteCodeRow {
                    code: InviteCode::new(code),
                    granted: uses,
                    disabled: disabled != 0,
                    for_account: Did::new(for_account).ok(),
                }),
                None => rejected.push(RejectedInviteCode {
                    code: InviteCode::new(code),
                    reason: if uses < 0 {
                        InviteCodeRejection::NegativeUses(uses)
                    } else {
                        InviteCodeRejection::UsesOverflow(uses)
                    },
                }),
            }
            (codes, rejected)
        },
    );

    let (invite_uses_by_did, invite_use_rejected_rows) = collect_by_did(
        fetch_all::<(String, String)>(&mut conn, &path, "SELECT code, usedBy FROM invite_code_use")
            .await?
            .into_iter()
            .map(|(code, used_by)| {
                Did::new(used_by)
                    .map(|did| (did, InviteCode::new(code)))
                    .map_err(|source| invalid("invite_code_use.usedBy", source))
            }),
    );

    let rejected_rows = actor_rejected_rows
        .into_iter()
        .chain(account_rejected_rows)
        .chain(app_password_rejected_rows)
        .chain(invite_use_rejected_rows)
        .collect();
    Ok(AccountDb {
        actors,
        rejected_actors,
        rejected_rows,
        creds_by_did,
        app_pws_by_did,
        invite_codes,
        rejected_codes,
        invite_uses_by_did,
    })
}

#[derive(Debug, Clone)]
pub struct BlockRow {
    pub cid: Cid,
    pub content: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RecordRow {
    pub collection: Nsid,
    pub rkey: Rkey,
    pub cid: CidLink,
    pub takedown_ref: Option<TakedownRef>,
}

#[derive(Debug, Clone)]
pub struct BlobRow {
    pub cid: CidLink,
    pub mime_type: MimeType,
    pub is_temp: bool,
    pub takedown_ref: Option<TakedownRef>,
}

pub struct ActorStore {
    pub repo_root_cid: Cid,
    pub repo_rev: Tid,
    pub blocks: Vec<BlockRow>,
    pub records: Vec<RecordRow>,
    pub blobs: Vec<BlobRow>,
    pub record_blobs: Vec<(CidLink, AtUri)>,
    pub prefs: Vec<(String, serde_json::Value)>,
    pub space_rows: i64,
    pub signing_key: SigningKey,
    pub pending_did_op: bool,
    pub kem_key: Option<p256::SecretKey>,
}

pub async fn read_actor_store(ref_dir: &Path, did: &Did) -> SqlResult<ActorStore> {
    let dir = actor_dir(ref_dir, did);
    let path = dir.join("store.sqlite");
    let mut conn = connect_read_only(&path).await?;
    let (root_cid, rev) = query_as::<_, (String, String)>("SELECT cid, rev FROM repo_root LIMIT 1")
        .fetch_optional(&mut conn)
        .await
        .map_err(|source| sqlite_err(&path, source))?
        .ok_or_else(|| {
            invalid(
                "repo_root",
                "this `actor store` doesn't have a row for `repo_root`",
            )
        })?;

    let blocks = parse_rows::<(String, Vec<u8>), _>(
        &mut conn,
        &path,
        "SELECT cid, content FROM repo_block",
        |(cid, content)| {
            let cid = Cid::from_str(&cid).map_err(|_| invalid("repo_block.cid", cid))?;
            if !sha256_matches(&cid, &content) {
                return Err(invalid(
                    "`repo_block.content` doesn't hash to the given CID",
                    cid,
                ));
            }
            Ok(BlockRow { cid, content })
        },
    )
    .await?;

    let records = parse_rows::<(String, String, String, String, Option<String>), _>(
        &mut conn,
        &path,
        "SELECT uri, cid, collection, rkey, takedownRef FROM record",
        |(uri, cid, collection, rkey, takedown_ref)| {
            let cid = CidLink::new(cid).map_err(|e| invalid("record.cid", e))?;
            let collection = Nsid::new(collection).map_err(|e| invalid("record.collection", e))?;
            let rkey = Rkey::new(rkey).map_err(|e| invalid("record.rkey", e))?;
            let parsed = AtUri::new(uri.clone()).map_err(|e| invalid("record.uri", e))?;
            match (parsed.collection(), parsed.rkey()) {
                (Some(c), Some(r)) if c == collection.as_str() && r == rkey.as_str() => {
                    Ok(RecordRow {
                        collection,
                        rkey,
                        cid,
                        takedown_ref: takedown_ref.map(TakedownRef::new),
                    })
                }
                _ => Err(invalid(
                    "`record.uri` hasn't got the same collection or rkey as what the collection/rkey say",
                    uri,
                )),
            }
        },
    )
    .await?;

    let blobs = parse_rows::<(String, String, Option<String>, Option<String>), _>(
        &mut conn,
        &path,
        "SELECT cid, mimeType, tempKey, takedownRef FROM blob",
        |(cid, mime_type, temp_key, takedown_ref)| {
            let cid = CidLink::new(cid).map_err(|e| invalid("blob.cid", e))?;
            let mime_type = MimeType::new(mime_type).map_err(|e| invalid("blob.mimeType", e))?;
            Ok(BlobRow {
                cid,
                mime_type,
                is_temp: temp_key.is_some(),
                takedown_ref: takedown_ref.map(TakedownRef::new),
            })
        },
    )
    .await?;

    let record_blobs = parse_rows::<(String, String), _>(
        &mut conn,
        &path,
        "SELECT blobCid, recordUri FROM record_blob",
        |(blob_cid, record_uri)| {
            let blob_cid = CidLink::new(blob_cid).map_err(|e| invalid("record_blob.blobCid", e))?;
            let uri = AtUri::new(record_uri).map_err(|e| invalid("record_blob.recordUri", e))?;
            Ok((blob_cid, uri))
        },
    )
    .await?;

    let prefs = parse_rows::<(String, String), _>(
        &mut conn,
        &path,
        "SELECT name, valueJson FROM account_pref",
        |(name, value_json)| {
            serde_json::from_str(&value_json)
                .map(|value| (name, value))
                .map_err(|_| invalid("account_pref.valueJson", value_json))
        },
    )
    .await?;

    let space_rows = space_row_count(&mut conn, &path).await?;
    let key_path = dir.join("key");
    let raw_key = std::fs::read(&key_path).map_err(|source| ReaderError::File {
        path: key_path,
        source,
    })?;
    let signing_key = SigningKey::from_slice(&raw_key).map_err(|_| {
        invalid(
            "signing key file of raw secp256k1",
            format!("{} bytes", raw_key.len()),
        )
    })?;

    let kem_key_path = dir.join("kem_key");
    let kem_key = if kem_key_path.is_file() {
        let raw_kem_key = std::fs::read(&kem_key_path).map_err(|source| ReaderError::File {
            path: kem_key_path,
            source,
        })?;
        let kem_key = p256::SecretKey::from_slice(&raw_kem_key).map_err(|_| {
            invalid(
                "kem key file of raw p256 scalar",
                format!("{} bytes", raw_kem_key.len()),
            )
        })?;
        Some(kem_key)
    } else {
        None
    };

    Ok(ActorStore {
        repo_root_cid: Cid::from_str(&root_cid).map_err(|_| invalid("repo_root.cid", root_cid))?,
        repo_rev: Tid::new(rev).map_err(|e| invalid("repo_root.rev", e))?,
        blocks,
        records,
        blobs,
        record_blobs,
        prefs,
        space_rows,
        signing_key,
        pending_did_op: dir.join("did-op").is_file(),
        kem_key,
    })
}

// So much BS just for counting some rows, I know, but why not? If it's a single row that's a little different from a 9zillion.
async fn space_row_count(conn: &mut SqliteConnection, path: &Path) -> SqlResult<i64> {
    let space_tables: Vec<String> = query_scalar::<_, String>(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND (name LIKE 'space%' OR name LIKE 'simplespace%' OR name LIKE 'memberspace%')")
        .fetch_all(&mut *conn).await.map_err(|source| sqlite_err(path, source))?
        .into_iter()
        .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
        .collect();
    if space_tables.is_empty() {
        return Ok(0);
    }
    query_scalar::<_, i64>(&format!(
        "SELECT {} AS total",
        space_tables
            .iter()
            .map(|n| format!("(SELECT COUNT(*) FROM \"{n}\")"))
            .collect::<Vec<_>>()
            .join(" + "),
    ))
    .fetch_one(conn)
    .await
    .map_err(|source| sqlite_err(path, source))
}

#[derive(Debug, Clone, Copy)]
pub struct ActorScan {
    pub bytes: usize,
    pub space_rows: i64,
    pub pending_did_op: bool,
}

pub async fn scan_actor_store(ref_dir: &Path, did: &Did) -> SqlResult<ActorScan> {
    let dir = actor_dir(ref_dir, did);
    let path = dir.join("store.sqlite");
    let mut conn = connect_read_only(&path).await?;
    let bytes = query_scalar::<_, i64>("SELECT COALESCE(SUM(LENGTH(content)), 0) FROM repo_block")
        .fetch_one(&mut conn)
        .await
        .map_err(|source| sqlite_err(&path, source))?;
    let space_rows = space_row_count(&mut conn, &path).await?;
    Ok(ActorScan {
        bytes: usize::try_from(bytes.max(0)).unwrap_or(usize::MAX),
        space_rows,
        pending_did_op: dir.join("did-op").is_file(),
    })
}

pub async fn read_max_seq(ref_dir: &Path) -> SqlResult<SequenceNumber> {
    let path = ref_dir.join("sequencer.sqlite");
    let mut conn = connect_read_only(&path).await?;
    let max = query_scalar::<_, i64>("SELECT COALESCE(MAX(seq), 0) FROM repo_seq")
        .fetch_one(&mut conn)
        .await
        .map_err(|source| sqlite_err(&path, source))?;
    SequenceNumber::new(max)
        .filter(|seq| seq.as_i64() <= MAX_SAFE_SEQ)
        .ok_or(ReaderError::SeqOutOfRange(max))
}
