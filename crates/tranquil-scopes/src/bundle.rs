use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use tranquil_types::Nsid;

use crate::scope::{
    Audience, Collection, IncludeScope, Lxm, RepoAction, RepoScope, RpcScope, Scope,
};
use crate::set::NonEmptySet;

#[derive(Debug, Clone, Deserialize)]
pub struct BundlePermission {
    pub resource: String,
    #[serde(default)]
    pub action: Option<Vec<String>>,
    #[serde(default)]
    pub collection: Option<Vec<String>>,
    #[serde(default)]
    pub lxm: Option<Vec<String>>,
    #[serde(default)]
    pub aud: Option<String>,
}

fn namespace_authority(nsid: &Nsid) -> &str {
    nsid.as_str()
        .rsplit_once('.')
        .map_or("", |(authority, _)| authority)
}

fn is_under_authority(target: &str, authority: &str) -> bool {
    target
        .strip_prefix(authority)
        .is_some_and(|rest| rest.starts_with('.'))
}

fn owned_nsids<'a>(values: &'a [String], authority: &'a str) -> impl Iterator<Item = Nsid> + 'a {
    values
        .iter()
        .filter(move |value| is_under_authority(value, authority))
        .filter_map(|value| Nsid::new(value.as_str()).ok())
}

fn repo_actions(actions: Option<&Vec<String>>) -> Option<BTreeSet<RepoAction>> {
    match actions {
        None => Some(RepoAction::ALL.into_iter().collect()),
        Some(values) => values
            .iter()
            .map(|value| RepoAction::parse_str(value))
            .collect(),
    }
}

pub fn expand_bundle(include: &IncludeScope, permissions: &[BundlePermission]) -> BTreeSet<Scope> {
    let authority = namespace_authority(include.nsid());

    let repo_actions_by_collection = permissions
        .iter()
        .filter(|permission| permission.resource == "repo")
        .filter_map(|permission| {
            let collections = permission.collection.as_ref()?;
            let actions = repo_actions(permission.action.as_ref())?;
            Some((collections, actions))
        })
        .flat_map(|(collections, actions)| {
            owned_nsids(collections, authority).map(move |nsid| (nsid, actions.clone()))
        })
        .fold(
            BTreeMap::<Nsid, BTreeSet<RepoAction>>::new(),
            |mut merged, (nsid, actions)| {
                merged.entry(nsid).or_default().extend(actions);
                merged
            },
        );

    let repo_scopes = repo_actions_by_collection
        .into_iter()
        .filter_map(|(nsid, actions)| {
            NonEmptySet::new(actions).map(|actions| {
                Scope::Repo(RepoScope::new(
                    NonEmptySet::of(Collection::Nsid(nsid)),
                    actions,
                ))
            })
        });

    let rpc_scopes = permissions
        .iter()
        .filter(|permission| permission.resource == "rpc")
        .filter_map(|permission| {
            let lxms = permission.lxm.as_ref()?;
            let aud = match &permission.aud {
                Some(aud) => Audience::parse_str(aud)?,
                None => Audience::Did(include.aud()?.clone()),
            };
            Some((lxms, aud))
        })
        .flat_map(|(lxms, aud)| {
            owned_nsids(lxms, authority).filter_map(move |nsid| {
                RpcScope::new(NonEmptySet::of(Lxm::Nsid(nsid)), aud.clone()).map(Scope::Rpc)
            })
        });

    repo_scopes.chain(rpc_scopes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn include(text: &str) -> IncludeScope {
        match text.parse::<Scope>().unwrap() {
            Scope::Include(include) => include,
            other => panic!("expected an include scope, got {other}"),
        }
    }

    fn permissions(json: serde_json::Value) -> Vec<BundlePermission> {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn expands_repo_and_rpc_entries() {
        let expanded = expand_bundle(
            &include("include:io.atcr.authFullApp?aud=did:web:api.atcr.io%23svc"),
            &permissions(serde_json::json!([
                { "resource": "repo", "collection": ["io.atcr.manifest"], "action": ["create"] },
                { "resource": "repo", "collection": ["io.atcr.manifest"], "action": ["delete"] },
                { "resource": "repo", "collection": ["io.atcr.tag"] },
                { "resource": "rpc", "lxm": ["io.atcr.getManifest"] },
                { "resource": "rpc", "lxm": ["io.atcr.listTags"], "aud": "*" },
            ])),
        );

        assert_eq!(
            expanded
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<String>>(),
            vec![
                "repo:io.atcr.manifest?action=create&action=delete",
                "repo:io.atcr.tag",
                "rpc:io.atcr.getManifest?aud=did:web:api.atcr.io%23svc",
                "rpc:io.atcr.listTags?aud=*",
            ]
        );
    }

    #[test]
    fn leaves_out_what_the_set_may_not_grant() {
        let expanded = expand_bundle(
            &include("include:io.atcr.authFullApp"),
            &permissions(serde_json::json!([
                { "resource": "repo", "collection": ["app.bsky.feed.post", "*", "io.atcrEvil.x"] },
                { "resource": "repo", "collection": ["io.atcr.manifest"], "action": ["create", "read"] },
                { "resource": "repo", "collection": ["io.atcr.manifest"], "action": [] },
                { "resource": "rpc", "lxm": ["io.atcr.getManifest"] },
                { "resource": "blob", "accept": ["*/*"] },
            ])),
        );

        assert!(expanded.is_empty(), "{expanded:?}");
    }
}
