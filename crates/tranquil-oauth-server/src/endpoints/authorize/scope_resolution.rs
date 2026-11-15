use std::collections::BTreeSet;

use serde::Serialize;
use tranquil_pds::cache::Cache;
use tranquil_pds::oauth::AuthorizationRequestParameters;
use tranquil_pds::oauth::permission_set_resolver::{FailedBundle, ResolvedBundle, resolve_bundles};
use tranquil_scopes::{Coverage, IncludeScope, ResolvedScopeSet, Scope, ScopeSet};

pub use tranquil_scopes::Authority;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeRejection {
    Unrecognized,
    NotRegistered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedScope {
    pub scope: String,
    pub reason: ScopeRejection,
}

pub struct Resolution {
    pub granted: ScopeSet,
    pub resolved: ResolvedScopeSet,
    pub bundles: Vec<ResolvedBundle>,
    pub failures: Vec<FailedBundle>,
    pub rejected: Vec<RejectedScope>,
}

pub fn requested_scopes(parameters: &AuthorizationRequestParameters) -> ScopeSet {
    parameters.scope.clone().unwrap_or_else(ScopeSet::atproto)
}

pub async fn resolve(
    cache: &dyn Cache,
    requested: &ScopeSet,
    unrecognized: &[String],
    authority: Authority<'_>,
    registered: Option<&ScopeSet>,
) -> Resolution {
    let (registered_scopes, not_registered) = match registered {
        Some(registered) => restrict_to_registered(requested, registered),
        None => (requested.clone(), Vec::new()),
    };

    let resolution = resolve_bundles(cache, &registered_scopes).await;
    let failed: BTreeSet<&IncludeScope> = resolution.failures.iter().map(|f| &f.include).collect();
    let granted = registered_scopes.filter_map(|scope| match scope {
        Scope::Include(include) if failed.contains(include) => None,
        resolved => Some(resolved.clone()),
    });
    let resolved = ResolvedScopeSet::resolve(&granted, &resolution.contents(), authority);

    let rejected = unrecognized
        .iter()
        .map(|raw| RejectedScope {
            scope: raw.clone(),
            reason: ScopeRejection::Unrecognized,
        })
        .chain(not_registered.iter().map(|scope| RejectedScope {
            scope: scope.to_string(),
            reason: ScopeRejection::NotRegistered,
        }))
        .collect();

    Resolution {
        granted,
        resolved,
        bundles: resolution.bundles,
        failures: resolution.failures,
        rejected,
    }
}

fn restrict_to_registered(requested: &ScopeSet, registered: &ScopeSet) -> (ScopeSet, Vec<Scope>) {
    let mut rejected = Vec::new();
    let kept = requested.filter_map(|scope| match registered.coverage(scope) {
        Coverage::Full => Some(scope.clone()),
        Coverage::Narrowed(narrowed) => {
            rejected.extend(narrowed_out(scope, &narrowed));
            Some(narrowed)
        }
        Coverage::Withheld => {
            rejected.push(scope.clone());
            None
        }
    });
    (kept, rejected)
}

/// The repo actions dropped when `requested` was narrowed to `narrowed`, as a scope of their own.
/// Only repo scopes are ever narrowed; anything else yields `None`.
fn narrowed_out(requested: &Scope, narrowed: &Scope) -> Option<Scope> {
    let (Scope::Repo(requested), Scope::Repo(narrowed)) = (requested, narrowed) else {
        return None;
    };
    requested
        .actions()
        .difference(narrowed.actions())
        .map(|actions| Scope::Repo(requested.with_actions(actions)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tranquil_infra::MemoryCache;
    use tranquil_scopes::DelegationScopeSet;

    fn scopes(text: &str) -> ScopeSet {
        ScopeSet::parse(text).unwrap().0
    }

    async fn cache_with(nsid: &str, contents: &str) -> MemoryCache {
        let c = MemoryCache::new();
        let key = tranquil_pds::cache_keys::permission_set_key(
            &tranquil_types::Nsid::new(nsid).unwrap(),
            None,
        );
        let json = serde_json::json!({
            "scope": contents,
            "title": null,
            "detail": null,
            "refreshed_at": chrono::Utc::now().timestamp(),
        })
        .to_string();
        let _ = c.set(&key, &json, Duration::from_secs(3600)).await;
        c
    }

    #[tokio::test]
    async fn includes_are_expanded_in_the_token_and_kept_in_the_grant() {
        let c = cache_with("io.atcr.authFullApp", "repo:io.atcr.manifest?action=create").await;
        let requested = scopes("atproto include:io.atcr.authFullApp");

        let resolution = resolve(&c, &requested, &[], Authority::FullSelf, None).await;

        assert_eq!(resolution.granted, requested);
        assert_eq!(
            resolution.resolved.to_string(),
            "atproto repo:io.atcr.manifest?action=create"
        );
        assert!(resolution.failures.is_empty());
    }

    #[tokio::test]
    async fn a_delegation_ceiling_applies_to_the_contents_of_a_set() {
        let c = cache_with(
            "io.atcr.authFullApp",
            "repo:io.atcr.manifest?action=create identity:*",
        )
        .await;
        let ceiling = DelegationScopeSet::parse("atproto repo:* blob:*/*").0;

        let resolution = resolve(
            &c,
            &scopes("atproto include:io.atcr.authFullApp"),
            &[],
            Authority::Delegated(&ceiling),
            None,
        )
        .await;

        assert_eq!(
            resolution.resolved.to_string(),
            "atproto repo:io.atcr.manifest?action=create"
        );
    }

    #[tokio::test]
    async fn scopes_the_client_never_registered_are_rejected() {
        let c = MemoryCache::new();

        let resolution = resolve(
            &c,
            &scopes("atproto identity:* repo:app.bsky.feed.post?action=create&action=delete"),
            &["chat".to_string()],
            Authority::FullSelf,
            Some(&scopes("atproto repo:*?action=create")),
        )
        .await;

        assert_eq!(
            resolution.resolved.to_string(),
            "atproto repo:app.bsky.feed.post?action=create"
        );
        assert_eq!(
            resolution.rejected,
            vec![
                RejectedScope {
                    scope: "chat".to_string(),
                    reason: ScopeRejection::Unrecognized,
                },
                RejectedScope {
                    scope: "repo:app.bsky.feed.post?action=delete".to_string(),
                    reason: ScopeRejection::NotRegistered,
                },
                RejectedScope {
                    scope: "identity:*".to_string(),
                    reason: ScopeRejection::NotRegistered,
                },
            ]
        );
    }

    #[tokio::test]
    async fn the_contents_of_a_registered_set_need_no_registration() {
        let c = cache_with("io.atcr.authFullApp", "identity:*").await;
        let requested = scopes("atproto include:io.atcr.authFullApp");

        let resolution = resolve(&c, &requested, &[], Authority::FullSelf, Some(&requested)).await;

        assert!(resolution.rejected.is_empty());
        assert_eq!(resolution.resolved.to_string(), "atproto identity:*");
    }
}
