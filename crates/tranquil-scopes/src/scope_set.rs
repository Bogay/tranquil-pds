use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::delegation::{Coverage, DelegationScopeSet, coverage};
use crate::error::{InsufficientScope, MissingAtproto, ScopeParseError};
use crate::scope::{IncludeScope, Scope};

pub(crate) fn write_joined<T: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    items: impl Iterator<Item = T>,
) -> fmt::Result {
    items.enumerate().try_for_each(|(index, item)| match index {
        0 => write!(f, "{item}"),
        _ => write!(f, " {item}"),
    })
}

pub(crate) fn parse_each<T: std::str::FromStr<Err = ScopeParseError> + Ord>(
    text: &str,
) -> (BTreeSet<T>, Vec<ScopeParseError>) {
    text.split_whitespace().map(str::parse::<T>).fold(
        (BTreeSet::new(), Vec::new()),
        |(mut parsed, mut rejected), result| {
            match result {
                Ok(scope) => {
                    parsed.insert(scope);
                }
                Err(error) => rejected.push(error),
            }
            (parsed, rejected)
        },
    )
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScopeSet(BTreeSet<Scope>);

impl ScopeSet {
    pub fn new(scopes: impl IntoIterator<Item = Scope>) -> Result<Self, MissingAtproto> {
        let scopes: BTreeSet<Scope> = scopes.into_iter().collect();
        match scopes.contains(&Scope::Atproto) {
            true => Ok(Self(scopes)),
            false => Err(MissingAtproto),
        }
    }

    pub fn atproto() -> Self {
        Self(BTreeSet::from([Scope::Atproto]))
    }

    pub fn with(mut self, scope: Scope) -> Self {
        self.0.insert(scope);
        self
    }

    pub fn parse(text: &str) -> Result<(Self, Vec<ScopeParseError>), MissingAtproto> {
        let (parsed, rejected) = parse_each(text);
        Ok((Self::new(parsed)?, rejected))
    }

    // This can never remove `atproto` since the scope set would be invalid without it.
    pub fn filter_map(&self, mut keep: impl FnMut(&Scope) -> Option<Scope>) -> Self {
        Self(
            self.0
                .iter()
                .filter_map(|scope| match scope {
                    Scope::Atproto => Some(Scope::Atproto),
                    other => keep(other),
                })
                .collect(),
        )
    }

    pub fn iter(&self) -> impl Iterator<Item = &Scope> + Clone {
        self.0.iter()
    }

    pub fn contains(&self, scope: &Scope) -> bool {
        self.0.contains(scope)
    }

    pub fn includes(&self) -> impl Iterator<Item = &IncludeScope> {
        self.0.iter().filter_map(|scope| match scope {
            Scope::Include(include) => Some(include),
            _ => None,
        })
    }

    pub fn allows(&self, required: &Scope) -> bool {
        self.0.iter().any(|held| held.covers(required))
    }

    pub fn require(&self, required: &Scope) -> Result<(), InsufficientScope> {
        match self.allows(required) {
            true => Ok(()),
            false => Err(InsufficientScope {
                required: required.clone(),
            }),
        }
    }

    pub fn coverage(&self, requested: &Scope) -> Coverage {
        coverage(self.0.iter(), requested)
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_joined(f, self.0.iter())
    }
}

impl Serialize for ScopeSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ScopeSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        // We don't care about parse errors here, return the valid scopes and drop the rest.
        Self::parse(&raw)
            .map(|(scopes, _)| scopes)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Authority<'a> {
    FullSelf,
    Delegated(&'a DelegationScopeSet),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedScopeSet(ScopeSet);

impl ResolvedScopeSet {
    pub fn resolve(
        granted: &ScopeSet,
        bundles: &BTreeMap<IncludeScope, BTreeSet<Scope>>,
        authority: Authority<'_>,
    ) -> Self {
        let expanded = ScopeSet(
            granted
                .iter()
                .flat_map(|scope| match scope {
                    Scope::Include(include) => bundles
                        .get(include)
                        .into_iter()
                        .flatten()
                        .filter(|scope| !matches!(scope, Scope::Include(_)))
                        .cloned()
                        .collect::<Vec<Scope>>(),
                    other => vec![other.clone()],
                })
                .collect(),
        );

        match authority {
            Authority::FullSelf => Self(expanded),
            Authority::Delegated(ceiling) => Self(ceiling.intersect(&expanded)),
        }
    }

    pub fn scopes(&self) -> &ScopeSet {
        &self.0
    }
}

impl fmt::Display for ResolvedScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::RepoAction;
    use tranquil_types::Nsid;

    fn set(text: &str) -> ScopeSet {
        let (scopes, rejected) = ScopeSet::parse(text).unwrap();
        assert!(rejected.is_empty(), "{rejected:?}");
        scopes
    }

    #[test]
    fn parse_requires_atproto() {
        assert_eq!(
            ScopeSet::parse("repo:app.bsky.feed.post"),
            Err(MissingAtproto)
        );
        assert_eq!(ScopeSet::parse(""), Err(MissingAtproto));
    }

    #[test]
    fn parse_keeps_valid_scopes_and_reports_the_rest() {
        let (scopes, rejected) =
            ScopeSet::parse("atproto blob repo:app.bsky.feed.post bogus:x").unwrap();

        assert_eq!(scopes, set("atproto repo:app.bsky.feed.post"));
        assert_eq!(
            rejected.iter().map(|e| e.raw.as_str()).collect::<Vec<_>>(),
            vec!["blob", "bogus:x"]
        );
    }

    #[test]
    fn display_is_sorted_and_deduplicated() {
        let scopes = set(
            "repo:app.bsky.feed.post atproto repo:app.bsky.feed.post?action=create&action=update&action=delete",
        );

        assert_eq!(scopes.to_string(), "atproto repo:app.bsky.feed.post");
    }

    #[test]
    fn allows_checks_every_held_scope() {
        let scopes = set("atproto repo:app.bsky.feed.post?action=create");

        assert!(scopes.allows(&"repo:app.bsky.feed.post?action=create".parse().unwrap()));
        assert!(!scopes.allows(&"repo:app.bsky.feed.post?action=delete".parse().unwrap()));
    }

    #[test]
    fn resolve_replaces_includes_with_their_contents() {
        let granted = set("atproto include:com.example.authBasic include:com.example.missing");
        let Some(Scope::Include(include)) = granted
            .iter()
            .find(|s| s.to_string() == "include:com.example.authBasic")
            .cloned()
        else {
            panic!("expected the include scope");
        };
        let post = Nsid::new("com.example.post").unwrap();
        let bundles = BTreeMap::from([(
            include,
            BTreeSet::from([Scope::repo(RepoAction::Create, &post)]),
        )]);

        let resolved = ResolvedScopeSet::resolve(&granted, &bundles, Authority::FullSelf);

        assert_eq!(
            resolved.to_string(),
            "atproto repo:com.example.post?action=create"
        );
    }

    #[test]
    fn resolve_applies_the_delegation_ceiling() {
        let granted = set("atproto repo:com.example.post identity:*");
        let (ceiling, _) = DelegationScopeSet::parse("atproto repo:*?action=create");

        let resolved =
            ResolvedScopeSet::resolve(&granted, &BTreeMap::new(), Authority::Delegated(&ceiling));

        assert_eq!(
            resolved.to_string(),
            "atproto repo:com.example.post?action=create"
        );
    }
}
