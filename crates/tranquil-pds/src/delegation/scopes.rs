use std::sync::LazyLock;

use tranquil_scopes::{
    AccountAction, AccountAttr, DelegationScope, DelegationScopeSet, IdentityAttr, NonEmptySet,
    RepoAction, Scope, Transition,
};

#[derive(Debug, serde::Serialize)]
pub struct ScopePreset {
    pub name: &'static str,
    pub label: &'static str,
    pub description: &'static str,
    pub scopes: DelegationScopeSet,
}

impl ScopePreset {
    pub fn matching(ceiling: &DelegationScopeSet) -> Option<&'static ScopePreset> {
        SCOPE_PRESETS
            .iter()
            .find(|preset| &preset.scopes == ceiling)
    }
}

pub static SCOPE_PRESETS: LazyLock<[ScopePreset; 4]> = LazyLock::new(|| {
    use DelegationScope::{RpcAll, Spec};

    let manage_account = Scope::account(AccountAttr::Any, AccountAction::Manage);

    [
        ScopePreset {
            name: "owner",
            label: "Owner",
            description: "Full control including delegation management",
            scopes: DelegationScopeSet::from_iter([
                Spec(Scope::Atproto),
                Spec(Scope::repo_any(RepoAction::all())),
                Spec(Scope::blob_any()),
                RpcAll,
                Spec(Scope::identity(IdentityAttr::Any)),
                Spec(manage_account.clone()),
                Spec(Scope::Transition(Transition::Generic)),
                Spec(Scope::Transition(Transition::ChatBsky)),
                Spec(Scope::Transition(Transition::Email)),
            ]),
        },
        ScopePreset {
            name: "admin",
            label: "Admin",
            description: "Manage account settings, post content, upload media",
            scopes: DelegationScopeSet::from_iter([
                Spec(Scope::Atproto),
                Spec(Scope::repo_any(RepoAction::all())),
                Spec(Scope::blob_any()),
                RpcAll,
                Spec(manage_account),
            ]),
        },
        ScopePreset {
            name: "editor",
            label: "Editor",
            description: "Post content and upload media",
            scopes: DelegationScopeSet::from_iter([
                Spec(Scope::Atproto),
                Spec(Scope::repo_any(NonEmptySet::of(RepoAction::Create))),
                Spec(Scope::repo_any(NonEmptySet::of(RepoAction::Update))),
                Spec(Scope::repo_any(NonEmptySet::of(RepoAction::Delete))),
                Spec(Scope::blob_any()),
                RpcAll,
            ]),
        },
        ScopePreset {
            name: "viewer",
            label: "Viewer",
            description: "Read-only access",
            scopes: DelegationScopeSet::default(),
        },
    ]
});

#[cfg(test)]
mod tests {
    use super::*;
    use tranquil_scopes::Coverage;

    fn covers(name: &str, scope: &str) -> bool {
        let preset = SCOPE_PRESETS.iter().find(|p| p.name == name).unwrap();
        preset.scopes.coverage(&scope.parse::<Scope>().unwrap()) == Coverage::Full
    }

    #[test]
    fn presets_gate_each_kind_of_scope() {
        let rpc = "rpc:app.bsky.actor.getProfile?aud=did:web:api.bsky.app";

        assert!(covers("owner", "identity:handle"));
        assert!(covers("owner", "account:email?action=manage"));
        assert!(covers("owner", "transition:chat.bsky"));
        assert!(covers("admin", "account:passkey?action=manage"));
        assert!(!covers("admin", "identity:handle"));
        assert!(covers("editor", "repo:app.bsky.feed.post?action=create"));
        assert!(covers("editor", "blob:image/png"));
        assert!(covers("editor", rpc));
        assert!(!covers("editor", "account:email?action=manage"));
        assert!(!covers("viewer", rpc));
        assert!(!covers("viewer", "repo:app.bsky.feed.post?action=create"));
    }

    #[test]
    fn a_stored_ceiling_finds_its_preset() {
        [
            (
                "atproto repo:* blob:*/* rpc:* identity:* account:*?action=manage \
                 transition:generic transition:chat.bsky transition:email",
                "owner",
            ),
            (
                "atproto repo:* blob:*/* rpc:* account:*?action=manage",
                "admin",
            ),
            (
                "atproto repo:*?action=create repo:*?action=update repo:*?action=delete \
                 blob:*/* rpc:*",
                "editor",
            ),
            ("", "viewer"),
        ]
        .into_iter()
        .for_each(|(stored, name)| {
            let ceiling = DelegationScopeSet::parse(stored).0;
            assert_eq!(ScopePreset::matching(&ceiling).map(|p| p.name), Some(name));
        });
    }
}
