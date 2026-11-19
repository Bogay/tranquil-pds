use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::ScopeParseError;
use crate::scope::{AccountAction, AccountAttr, RepoAction, RepoScope, Scope, Transition};
use crate::scope_set::{ScopeSet, parse_each, write_joined};
use crate::set::NonEmptySet;

const RPC_ALL: &str = "rpc:*";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Coverage {
    Full,
    Narrowed(Scope),
    Withheld,
}

pub(crate) trait Ceiling {
    fn covers(&self, required: &Scope) -> bool;
    fn as_repo(&self) -> Option<&RepoScope>;
}

impl Ceiling for Scope {
    fn covers(&self, required: &Scope) -> bool {
        Scope::covers(self, required)
    }

    fn as_repo(&self) -> Option<&RepoScope> {
        match self {
            Scope::Repo(repo) => Some(repo),
            _ => None,
        }
    }
}

pub(crate) fn coverage<'a, C: Ceiling + 'a>(
    ceiling: impl Iterator<Item = &'a C> + Clone,
    requested: &Scope,
) -> Coverage {
    // `atproto` can't be meaningfully checked, it is always included and can't be rejected.
    if matches!(requested, Scope::Atproto) || ceiling.clone().any(|held| held.covers(requested)) {
        return Coverage::Full;
    }
    let Scope::Repo(repo) = requested else {
        return Coverage::Withheld;
    };

    let actions = ceiling
        .filter_map(Ceiling::as_repo)
        .filter(|held| held.covers_collections(repo))
        .flat_map(|held| held.actions().iter().copied())
        .filter(|action| repo.actions().contains(action));

    match NonEmptySet::new(actions) {
        None => Coverage::Withheld,
        Some(actions) if &actions == repo.actions() => Coverage::Full,
        Some(actions) => Coverage::Narrowed(Scope::Repo(repo.with_actions(actions))),
    }
}

/// `DelegationScope` can never be converted to a `Scope`, and will only
/// ever be used for "ceiling" checks against actual scopes requested in
/// a session.
///
/// The reason for this is that `DelegationScope` expresses the maximum
/// possible scopes a controller is allowed to accept on behalf of the
/// delegated account, and standard atproto scopes struggle to express
/// that, they're designed to _limit_ scopes.
///
/// Add any special cases to `DelegationScope` to enable the delegated
/// OAuth model, like `RpcAll` which matches the invalid scope `rpc*`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegationScope {
    Spec(Scope),
    RpcAll,
}

impl FromStr for DelegationScope {
    type Err = ScopeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            RPC_ALL => Ok(Self::RpcAll),
            _ => s.parse::<Scope>().map(Self::Spec),
        }
    }
}

impl fmt::Display for DelegationScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spec(scope) => scope.fmt(f),
            Self::RpcAll => f.write_str(RPC_ALL),
        }
    }
}

impl Ceiling for DelegationScope {
    fn covers(&self, required: &Scope) -> bool {
        match (self, required) {
            (Self::Spec(held), required) => held.covers(required),
            (Self::RpcAll, required) => matches!(required, Scope::Rpc(_)),
        }
    }

    fn as_repo(&self) -> Option<&RepoScope> {
        match self {
            Self::Spec(scope) => scope.as_repo(),
            Self::RpcAll => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelegationScopeSet(BTreeSet<DelegationScope>);

impl DelegationScopeSet {
    pub fn parse(text: &str) -> (Self, Vec<ScopeParseError>) {
        let (parsed, rejected) = parse_each(text);
        (Self(parsed), rejected)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn coverage(&self, requested: &Scope) -> Coverage {
        match requested {
            Scope::Transition(transition) if self.grants(*transition) => Coverage::Full,
            _ => coverage(self.0.iter(), requested),
        }
    }

    fn grants(&self, transition: Transition) -> bool {
        let rpc_all = self.0.contains(&DelegationScope::RpcAll);
        match transition {
            Transition::Generic => {
                rpc_all
                    && self.coverage(&Scope::repo_any(RepoAction::all())) == Coverage::Full
                    && self.coverage(&Scope::blob_any()) == Coverage::Full
            }
            Transition::ChatBsky => rpc_all,
            Transition::Email => {
                self.coverage(&Scope::account(AccountAttr::Email, AccountAction::Read))
                    == Coverage::Full
            }
        }
    }

    pub fn intersect(&self, requested: &ScopeSet) -> ScopeSet {
        requested.filter_map(|scope| match self.coverage(scope) {
            Coverage::Full => Some(scope.clone()),
            Coverage::Narrowed(narrowed) => Some(narrowed),
            Coverage::Withheld => None,
        })
    }
}

impl FromIterator<DelegationScope> for DelegationScopeSet {
    fn from_iter<I: IntoIterator<Item = DelegationScope>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl fmt::Display for DelegationScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_joined(f, self.0.iter())
    }
}

impl Serialize for DelegationScopeSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for DelegationScopeSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::parse(&raw).0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ceiling(text: &str) -> DelegationScopeSet {
        let (scopes, rejected) = DelegationScopeSet::parse(text);
        assert!(rejected.is_empty(), "{rejected:?}");
        scopes
    }

    fn scope(text: &str) -> Scope {
        text.parse().unwrap()
    }

    #[test]
    fn transition_scopes_need_rpc_all() {
        use DelegationScope::{RpcAll, Spec};

        let generic = Scope::Transition(Transition::Generic);
        let chat = Scope::Transition(Transition::ChatBsky);
        let writes = Spec(Scope::repo_any(RepoAction::all()));
        let blobs = Spec(Scope::blob_any());

        let with_rpc = DelegationScopeSet::from_iter([writes.clone(), blobs.clone(), RpcAll]);
        assert_eq!(with_rpc.coverage(&generic), Coverage::Full);
        assert_eq!(with_rpc.coverage(&chat), Coverage::Full);

        let without_rpc = DelegationScopeSet::from_iter([writes, blobs]);
        assert_eq!(without_rpc.coverage(&generic), Coverage::Withheld);
        assert_eq!(without_rpc.coverage(&chat), Coverage::Withheld);
    }

    #[test]
    fn any_endpoint_on_any_service_is_only_valid_in_a_ceiling() {
        assert!("rpc:*".parse::<Scope>().is_err());
        assert_eq!(ceiling("rpc:*").to_string(), "rpc:*");
        assert_eq!(
            ceiling("rpc:*").coverage(&scope(
                "rpc:app.bsky.feed.getTimeline?aud=did:web:a.example"
            )),
            Coverage::Full
        );
        assert!(
            "rpc:app.bsky.feed.getTimeline"
                .parse::<DelegationScope>()
                .is_err()
        );
    }

    #[test]
    fn repo_actions_are_narrowed_across_ceiling_scopes() {
        let requested = scope("repo:io.atcr.manifest?action=create&action=delete");

        assert_eq!(
            ceiling("repo:*?action=create repo:*?action=delete").coverage(&requested),
            Coverage::Full
        );
        assert_eq!(
            ceiling("repo:*?action=create").coverage(&requested),
            Coverage::Narrowed(scope("repo:io.atcr.manifest?action=create"))
        );
        assert_eq!(
            ceiling("repo:*?action=update").coverage(&requested),
            Coverage::Withheld
        );
    }

    #[test]
    fn intersect_keeps_what_fits_under_the_ceiling() {
        let (requested, _) =
            ScopeSet::parse("atproto repo:io.atcr.manifest identity:* blob:image/png").unwrap();

        assert_eq!(
            ceiling("repo:*?action=create blob:*/*")
                .intersect(&requested)
                .to_string(),
            "atproto repo:io.atcr.manifest?action=create blob:image/png"
        );
    }
}
