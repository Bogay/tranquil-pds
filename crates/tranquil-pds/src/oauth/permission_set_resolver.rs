use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tranquil_scopes::{IncludeScope, Scope, ScopeSet, expand_bundle};

use super::permission_set_fetch::{ScopeExpansionError, fetch_bundle};
use crate::cache::Cache;
use crate::cache_keys::permission_set_key;

#[derive(Serialize, Deserialize)]
struct CachedPermissionSet {
    scope: String,
    title: Option<String>,
    detail: Option<String>,
    #[serde(default)]
    refreshed_at: i64,
}

const STALE_AFTER_SECS: i64 = 24 * 60 * 60;
const PERMISSION_SET_CACHE_TTL_SECS: u64 = 90 * 24 * 60 * 60;

fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

fn is_stale(refreshed_at: i64) -> bool {
    now_secs().saturating_sub(refreshed_at) >= STALE_AFTER_SECS
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveFailure {
    // Couldn't connect to PDS
    Unreachable,
    // Connected to PDS, but the lexicon record doesn't exist
    NotFound,
    // A lexicon exists, but it isn't a `permission-set` (e.g. a query or record type).
    NotAPermissionSet,
    // Lexicon doc was malformed (no main, no permissions)
    MalformedLexicon,
    // The doc is valid, but grants nothing usable (i.e. empty permissions, or permissions are from a different namespace)
    EmptyPermissions,
}

#[derive(Debug, Clone)]
pub struct ResolvedBundle {
    pub include: IncludeScope,
    pub title: Option<String>,
    pub detail: Option<String>,
    pub scopes: BTreeSet<Scope>,
}

#[derive(Debug, Clone)]
pub struct FailedBundle {
    pub include: IncludeScope,
    pub reason: ResolveFailure,
}

#[derive(Debug, Clone, Default)]
pub struct BundleResolution {
    pub bundles: Vec<ResolvedBundle>,
    pub failures: Vec<FailedBundle>,
}

impl BundleResolution {
    pub fn contents(&self) -> BTreeMap<IncludeScope, BTreeSet<Scope>> {
        self.bundles
            .iter()
            .map(|bundle| (bundle.include.clone(), bundle.scopes.clone()))
            .collect()
    }
}

pub async fn resolve_bundles(cache: &dyn Cache, scopes: &ScopeSet) -> BundleResolution {
    let results = futures::future::join_all(
        scopes
            .includes()
            .map(|include| async move { (include, resolve_one(cache, include).await) }),
    )
    .await;

    results.into_iter().fold(
        BundleResolution::default(),
        |mut resolution, (include, result)| {
            match result {
                Ok(bundle) => resolution.bundles.push(bundle),
                Err(reason) => resolution.failures.push(FailedBundle {
                    include: include.clone(),
                    reason,
                }),
            }
            resolution
        },
    )
}

fn bundle_from(include: &IncludeScope, cached: CachedPermissionSet) -> ResolvedBundle {
    ResolvedBundle {
        include: include.clone(),
        title: cached.title,
        detail: cached.detail,
        scopes: cached
            .scope
            .split_whitespace()
            .filter_map(|scope| scope.parse().ok())
            .collect(),
    }
}

async fn fetch_and_expand(
    include: &IncludeScope,
) -> Result<CachedPermissionSet, ScopeExpansionError> {
    let fetched = fetch_bundle(include.nsid()).await?;
    let scopes = expand_bundle(include, &fetched.permissions);
    if scopes.is_empty() {
        return Err(ScopeExpansionError::EmptyPermissions);
    }
    Ok(CachedPermissionSet {
        scope: scopes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<String>>()
            .join(" "),
        title: fetched.title,
        detail: fetched.detail,
        refreshed_at: now_secs(),
    })
}

async fn resolve_one(
    cache: &dyn Cache,
    include: &IncludeScope,
) -> Result<ResolvedBundle, ResolveFailure> {
    let key = permission_set_key(include.nsid(), include.aud().map(|aud| aud.as_str()));

    let cached = cache
        .get(&key)
        .await
        .and_then(|json| serde_json::from_str::<CachedPermissionSet>(&json).ok());

    match cached {
        Some(fresh) if !is_stale(fresh.refreshed_at) => Ok(bundle_from(include, fresh)),
        stale => match fetch_and_expand(include).await {
            Ok(fetched) => {
                if let Ok(json) = serde_json::to_string(&fetched) {
                    let _ = cache
                        .set(
                            &key,
                            &json,
                            Duration::from_secs(PERMISSION_SET_CACHE_TTL_SECS),
                        )
                        .await;
                }
                Ok(bundle_from(include, fetched))
            }
            Err(error) => stale
                .map(|cached| bundle_from(include, cached))
                .ok_or_else(|| map_err(&error)),
        },
    }
}

fn map_err(e: &ScopeExpansionError) -> ResolveFailure {
    use ScopeExpansionError as E;
    match e {
        E::RecordNotFound => ResolveFailure::NotFound,
        E::UnexpectedType(_) => ResolveFailure::NotAPermissionSet,
        E::MissingDefinition(_) => ResolveFailure::MalformedLexicon,
        E::EmptyPermissions => ResolveFailure::EmptyPermissions,
        E::DnsResolution(_) | E::HttpFailed(_) | E::DidResolution(_) => ResolveFailure::Unreachable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Nsid;
    use tranquil_infra::MemoryCache;
    use tranquil_scopes::RepoAction;

    const SEED_TTL: Duration = Duration::from_secs(3600);

    fn scopes(text: &str) -> ScopeSet {
        ScopeSet::parse(text).unwrap().0
    }

    async fn seed_at(cache: &MemoryCache, include: &IncludeScope, scope: &str, refreshed_at: i64) {
        let key = permission_set_key(include.nsid(), include.aud().map(|aud| aud.as_str()));
        let val = serde_json::to_string(&CachedPermissionSet {
            scope: scope.to_string(),
            title: Some("Basic".into()),
            detail: None,
            refreshed_at,
        })
        .unwrap();
        let _ = cache.set(&key, &val, SEED_TTL).await;
    }

    #[tokio::test]
    async fn cache_hit_resolves_without_network() {
        let cache = MemoryCache::new();
        let requested = scopes("atproto include:io.atcr.authFullApp");
        let include = requested.includes().next().unwrap();
        seed_at(
            &cache,
            include,
            "repo:io.atcr.manifest?action=create",
            now_secs(),
        )
        .await;

        let resolution = resolve_bundles(&cache, &requested).await;

        assert!(resolution.failures.is_empty());
        assert_eq!(resolution.bundles.len(), 1);
        assert_eq!(
            resolution.bundles[0].scopes,
            BTreeSet::from([Scope::repo(
                RepoAction::Create,
                &Nsid::new("io.atcr.manifest").unwrap()
            )])
        );
    }

    #[tokio::test]
    async fn stale_entry_is_served_when_refresh_fails() {
        let cache = MemoryCache::new();
        let requested = scopes("atproto include:nonexistent.fake.permissionSet");
        let include = requested.includes().next().unwrap();
        seed_at(
            &cache,
            include,
            "repo:nonexistent.fake.record?action=create",
            now_secs() - STALE_AFTER_SECS - 1,
        )
        .await;

        let resolution = resolve_bundles(&cache, &requested).await;

        assert!(
            resolution.failures.is_empty(),
            "stale entry should survive an unresolvable publisher"
        );
        assert_eq!(resolution.bundles.len(), 1);
    }
}
