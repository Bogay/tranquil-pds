use crate::scope::{
    AccountAction, AccountAttr, AccountScope, Audience, BlobScope, IdentityAttr, IdentityScope,
    Lxm, RepoScope, RpcScope, Scope, Transition,
};
use crate::set::NonEmptySet;

fn is_chat(lxm: &Lxm) -> bool {
    matches!(lxm, Lxm::Nsid(nsid) if nsid.as_str().starts_with("chat.bsky."))
}

fn is_concrete(lxm: &Lxm) -> bool {
    matches!(lxm, Lxm::Nsid(_))
}

impl RepoScope {
    fn covers(&self, required: &RepoScope) -> bool {
        self.covers_collections(required) && required.actions().is_subset(self.actions())
    }
}

impl BlobScope {
    fn covers(&self, required: &BlobScope) -> bool {
        required
            .accept()
            .iter()
            .all(|wanted| self.accept().iter().any(|held| held.covers(wanted)))
    }
}

fn lxm_covers(held: &NonEmptySet<Lxm>, required: &NonEmptySet<Lxm>) -> bool {
    held.contains(&Lxm::Any) || required.is_subset(held)
}

impl RpcScope {
    fn covers(&self, required: &RpcScope) -> bool {
        let aud_covered = match (self.aud(), required.aud()) {
            (Audience::Any, _) => true,
            (held, wanted) => held == wanted,
        };
        aud_covered && lxm_covers(self.lxm(), required.lxm())
    }
}

impl AccountScope {
    fn covers(&self, required: &AccountScope) -> bool {
        let attr_covered = self.attr() == AccountAttr::Any || self.attr() == required.attr();
        let actions_covered = self.actions().contains(&AccountAction::Manage)
            || required.actions().is_subset(self.actions());
        attr_covered && actions_covered
    }
}

impl IdentityScope {
    fn covers(&self, required: &IdentityScope) -> bool {
        self.attr() == IdentityAttr::Any || self.attr() == required.attr()
    }
}

impl Scope {
    pub fn covers(&self, required: &Scope) -> bool {
        match (self, required) {
            (Scope::Atproto, Scope::Atproto) => true,
            (Scope::Transition(held), Scope::Transition(wanted)) => held == wanted,
            (Scope::Transition(Transition::Generic), Scope::Repo(_) | Scope::Blob(_)) => true,
            (Scope::Transition(Transition::Generic), Scope::Rpc(wanted)) => wanted
                .lxm()
                .iter()
                .all(|lxm| is_concrete(lxm) && !is_chat(lxm)),
            (Scope::Transition(Transition::ChatBsky), Scope::Rpc(wanted)) => {
                wanted.lxm().iter().all(is_chat)
            }
            (Scope::Transition(Transition::Email), Scope::Account(wanted)) => {
                wanted.attr() == AccountAttr::Email
                    && !wanted.actions().contains(&AccountAction::Manage)
            }
            (Scope::Repo(held), Scope::Repo(wanted)) => held.covers(wanted),
            (Scope::Blob(held), Scope::Blob(wanted)) => held.covers(wanted),
            (Scope::Rpc(held), Scope::Rpc(wanted)) => held.covers(wanted),
            (Scope::Account(held), Scope::Account(wanted)) => held.covers(wanted),
            (Scope::Identity(held), Scope::Identity(wanted)) => held.covers(wanted),
            (Scope::Include(held), Scope::Include(wanted)) => held == wanted,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::scope::Scope;

    fn covers(held: &str, wanted: &str) -> bool {
        held.parse::<Scope>()
            .unwrap()
            .covers(&wanted.parse::<Scope>().unwrap())
    }

    #[test]
    fn repo() {
        assert!(covers("repo:*", "repo:app.bsky.feed.post?action=create"));
        assert!(!covers("repo:app.bsky.feed.post", "repo:*"));
        assert!(!covers("repo:*?action=create", "repo:*?action=delete"));
        assert!(!covers(
            "repo:app.bsky.feed.post",
            "repo:app.bsky.feed.like"
        ));
    }

    #[test]
    fn blob() {
        assert!(covers("blob:*/*", "blob:image/png"));
        assert!(covers("blob:image/*", "blob:image/png"));
        assert!(!covers("blob:image/*", "blob:video/mp4"));
        assert!(!covers("blob:image/png", "blob:image/*"));
    }

    #[test]
    fn rpc() {
        let timeline = "rpc:app.bsky.feed.getTimeline?aud=did:web:a.example";
        assert!(covers("rpc:*?aud=did:web:a.example", timeline));
        assert!(covers("rpc:app.bsky.feed.getTimeline?aud=*", timeline));
        assert!(!covers("rpc:app.bsky.feed.getFeed?aud=*", timeline));
        assert!(!covers("rpc:*?aud=did:web:b.example", timeline));
    }

    #[test]
    fn rpc_audience_must_match_exactly() {
        let bare = "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app";
        let appview = "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview";
        let labeler = "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23atproto_labeler";

        assert!(covers(bare, bare));
        assert!(covers(appview, appview));
        assert!(
            !covers(bare, appview),
            "a bare DID grants nothing to its services"
        );
        assert!(
            !covers(appview, bare),
            "one service must not widen to the whole DID"
        );
        assert!(!covers(appview, labeler));
    }

    #[test]
    fn account_and_identity() {
        assert!(covers(
            "account:*?action=manage",
            "account:passkey?action=manage"
        ));
        assert!(covers("account:email?action=manage", "account:email"));
        assert!(!covers("account:email", "account:email?action=manage"));
        assert!(!covers(
            "account:email?action=manage",
            "account:*?action=manage"
        ));
        assert!(covers("identity:*", "identity:handle"));
        assert!(!covers("identity:handle", "identity:*"));
    }

    #[test]
    fn transition_scopes() {
        assert!(covers("transition:generic", "repo:app.bsky.feed.post"));
        assert!(covers("transition:generic", "blob:image/png"));
        assert!(covers(
            "transition:generic",
            "rpc:app.bsky.feed.getTimeline?aud=did:web:a.example"
        ));
        assert!(!covers(
            "transition:generic",
            "rpc:chat.bsky.convo.listConvos?aud=did:web:a.example"
        ));
        assert!(!covers("transition:generic", "rpc:*?aud=did:web:a.example"));
        assert!(covers(
            "transition:chat.bsky",
            "rpc:chat.bsky.convo.listConvos?aud=did:web:a.example"
        ));
        assert!(covers("transition:email", "account:email"));
        assert!(!covers("transition:email", "account:email?action=manage"));
        assert!(!covers("transition:generic", "account:email"));
    }
}
