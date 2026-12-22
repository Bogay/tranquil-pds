use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tranquil_types::{Did, DidRef, Nsid, Skey, SpaceType};

use crate::error::{ParseFailure, ScopeParseError};
use crate::set::NonEmptySet;
use crate::syntax::{ScopeSyntax, write_scope};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Transition {
    Generic,
    ChatBsky,
    Email,
}

impl Transition {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "generic" => Some(Self::Generic),
            "chat.bsky" => Some(Self::ChatBsky),
            "email" => Some(Self::Email),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::ChatBsky => "chat.bsky",
            Self::Email => "email",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoAction {
    Create,
    Update,
    Delete,
}

impl RepoAction {
    pub const ALL: [RepoAction; 3] = [Self::Create, Self::Update, Self::Delete];

    pub fn all() -> NonEmptySet<Self> {
        NonEmptySet::of(Self::Create)
            .with(Self::Update)
            .with(Self::Delete)
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccountAction {
    Read,
    Manage,
}

impl AccountAction {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "manage" => Some(Self::Manage),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Manage => "manage",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AccountAttr {
    Email,
    Repo,
    Status,
    // All attributes below are non-standard Tranquil extensions, to support
    // the Tranquil dashboard being a standard OAuth client.
    Password,
    Passkey,
    Totp,
    AppPassword,
    Session,
    Delegation,
    Sso,
    NotificationPrefs,
    Deletion,
    Admin,
    Any,
}

impl AccountAttr {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "email" => Some(Self::Email),
            "repo" => Some(Self::Repo),
            "status" => Some(Self::Status),
            "password" => Some(Self::Password),
            "passkey" => Some(Self::Passkey),
            "totp" => Some(Self::Totp),
            "appPassword" => Some(Self::AppPassword),
            "session" => Some(Self::Session),
            "delegation" => Some(Self::Delegation),
            "sso" => Some(Self::Sso),
            "notificationPrefs" => Some(Self::NotificationPrefs),
            "deletion" => Some(Self::Deletion),
            "admin" => Some(Self::Admin),
            "*" => Some(Self::Any),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::Repo => "repo",
            Self::Status => "status",
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Totp => "totp",
            Self::AppPassword => "appPassword",
            Self::Session => "session",
            Self::Delegation => "delegation",
            Self::Sso => "sso",
            Self::NotificationPrefs => "notificationPrefs",
            Self::Deletion => "deletion",
            Self::Admin => "admin",
            Self::Any => "*",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityAttr {
    Handle,
    Any,
}

impl IdentityAttr {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "handle" => Some(Self::Handle),
            "*" => Some(Self::Any),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Handle => "handle",
            Self::Any => "*",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Collection {
    Any,
    Nsid(Nsid),
}

impl Collection {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            nsid => Nsid::new(nsid).ok().map(Self::Nsid),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::Nsid(nsid) => nsid.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lxm {
    Any,
    Nsid(Nsid),
}

impl Lxm {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            nsid => Nsid::new(nsid).ok().map(Self::Nsid),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::Nsid(nsid) => nsid.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Audience {
    Any,
    Did(DidRef),
}

impl Audience {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            did => DidRef::new(did).ok().map(Self::Did),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::Did(did) => did.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Accept(String);

fn is_mime_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
                )
        })
}

impl Accept {
    pub const ANY: &'static str = "*/*";

    pub fn parse_str(s: &str) -> Option<Self> {
        let lowered = s.to_ascii_lowercase();
        let (kind, subtype) = lowered.split_once('/')?;
        let valid = match (kind, subtype) {
            ("*", "*") => true,
            ("*", _) => false,
            (kind, "*") => is_mime_token(kind),
            (kind, subtype) => is_mime_token(kind) && is_mime_token(subtype),
        };
        valid.then_some(Self(lowered))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn covers(&self, other: &Accept) -> bool {
        match self.0.strip_suffix("/*") {
            Some("*") => true,
            Some(kind) => other
                .0
                .split_once('/')
                .is_some_and(|(other_kind, _)| other_kind == kind),
            None => self == other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoScope {
    collections: NonEmptySet<Collection>,
    actions: NonEmptySet<RepoAction>,
}

impl RepoScope {
    pub fn new(collections: NonEmptySet<Collection>, actions: NonEmptySet<RepoAction>) -> Self {
        let collections = match collections.contains(&Collection::Any) {
            true => NonEmptySet::of(Collection::Any),
            false => collections,
        };
        Self {
            collections,
            actions,
        }
    }

    pub fn collections(&self) -> &NonEmptySet<Collection> {
        &self.collections
    }

    pub fn actions(&self) -> &NonEmptySet<RepoAction> {
        &self.actions
    }

    pub fn with_actions(&self, actions: NonEmptySet<RepoAction>) -> Self {
        Self {
            collections: self.collections.clone(),
            actions,
        }
    }

    pub(crate) fn covers_collections(&self, other: &RepoScope) -> bool {
        self.collections.contains(&Collection::Any)
            || other.collections.is_subset(&self.collections)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BlobScope {
    accept: NonEmptySet<Accept>,
}

impl BlobScope {
    pub fn new(accept: NonEmptySet<Accept>) -> Self {
        let kept: Vec<Accept> = accept
            .iter()
            .filter(|candidate| {
                !accept
                    .iter()
                    .any(|other| other != *candidate && other.covers(candidate))
            })
            .cloned()
            .collect();
        Self {
            accept: NonEmptySet::new(kept)
                .expect("a pattern no other pattern covers always remains"),
        }
    }

    pub fn accept(&self) -> &NonEmptySet<Accept> {
        &self.accept
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RpcScope {
    lxm: NonEmptySet<Lxm>,
    aud: Audience,
}

impl RpcScope {
    // RPC scopes have a special restriction, `lxm` and `aud` can't both be wildcards,
    // and so we have to verify that here and construction can fail.
    pub fn new(lxm: NonEmptySet<Lxm>, aud: Audience) -> Option<Self> {
        let lxm = match lxm.contains(&Lxm::Any) {
            true => NonEmptySet::of(Lxm::Any),
            false => lxm,
        };
        let too_broad = lxm.contains(&Lxm::Any) && aud == Audience::Any;
        (!too_broad).then_some(Self { lxm, aud })
    }

    pub fn lxm(&self) -> &NonEmptySet<Lxm> {
        &self.lxm
    }

    pub fn aud(&self) -> &Audience {
        &self.aud
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountScope {
    attr: AccountAttr,
    actions: NonEmptySet<AccountAction>,
}

impl AccountScope {
    pub fn new(attr: AccountAttr, actions: NonEmptySet<AccountAction>) -> Self {
        let actions = match actions.contains(&AccountAction::Manage) {
            true => NonEmptySet::of(AccountAction::Manage),
            false => actions,
        };
        Self { attr, actions }
    }

    pub fn attr(&self) -> AccountAttr {
        self.attr
    }

    pub fn actions(&self) -> &NonEmptySet<AccountAction> {
        &self.actions
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdentityScope {
    attr: IdentityAttr,
}

impl IdentityScope {
    pub fn new(attr: IdentityAttr) -> Self {
        Self { attr }
    }

    pub fn attr(&self) -> IdentityAttr {
        self.attr
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncludeScope {
    nsid: Nsid,
    aud: Option<DidRef>,
}

impl IncludeScope {
    pub fn new(nsid: Nsid, aud: Option<DidRef>) -> Self {
        Self { nsid, aud }
    }

    pub fn nsid(&self) -> &Nsid {
        &self.nsid
    }

    pub fn aud(&self) -> Option<&DidRef> {
        self.aud.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScopeSpaceType {
    Any,
    Type(SpaceType),
}

impl ScopeSpaceType {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            stype => SpaceType::new(stype).ok().map(Self::Type),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::Type(stype) => stype.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceAuthority {
    Any,
    GrantingUser,
    Did(Did),
}

impl SpaceAuthority {
    pub const WHEN_OMITTED: Self = Self::GrantingUser;

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            "self" => Some(Self::GrantingUser),
            did => Did::new(did).ok().map(Self::Did),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::GrantingUser => "self",
            Self::Did(did) => did.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ScopeSkey {
    Any,
    Skey(Skey),
}

impl ScopeSkey {
    pub const WHEN_OMITTED: Self = Self::Any;

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "*" => Some(Self::Any),
            skey => Skey::new(skey).ok().map(Self::Skey),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Any => "*",
            Self::Skey(skey) => skey.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceReadLevel {
    OwnRepo,
    WholeSpace,
}

impl SpaceReadLevel {
    fn widest(self, other: Self) -> Self {
        match (self, other) {
            (Self::OwnRepo, Self::OwnRepo) => Self::OwnRepo,
            _ => Self::WholeSpace,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceWriteVerb {
    Create,
    Update,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceAction {
    Read(SpaceReadLevel),
    Write(SpaceWriteVerb),
}

impl SpaceAction {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "read_self" => Some(Self::Read(SpaceReadLevel::OwnRepo)),
            "read" => Some(Self::Read(SpaceReadLevel::WholeSpace)),
            "create" => Some(Self::Write(SpaceWriteVerb::Create)),
            "update" => Some(Self::Write(SpaceWriteVerb::Update)),
            "delete" => Some(Self::Write(SpaceWriteVerb::Delete)),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read(SpaceReadLevel::OwnRepo) => "read_self",
            Self::Read(SpaceReadLevel::WholeSpace) => "read",
            Self::Write(SpaceWriteVerb::Create) => "create",
            Self::Write(SpaceWriteVerb::Update) => "update",
            Self::Write(SpaceWriteVerb::Delete) => "delete",
        }
    }

    fn split(self) -> (Option<SpaceReadLevel>, Option<SpaceWriteVerb>) {
        match self {
            Self::Read(level) => (Some(level), None),
            Self::Write(verb) => (None, Some(verb)),
        }
    }

    fn defaults() -> NonEmptySet<Self> {
        NonEmptySet::of(Self::Read(SpaceReadLevel::WholeSpace))
            .with(Self::Write(SpaceWriteVerb::Create))
            .with(Self::Write(SpaceWriteVerb::Update))
            .with(Self::Write(SpaceWriteVerb::Delete))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceCollections {
    Declared,
    Any,
    Listed(NonEmptySet<Nsid>),
}

impl SpaceCollections {
    fn from_collections(collections: &NonEmptySet<Collection>) -> Self {
        collections
            .iter()
            .map(|collection| match collection {
                Collection::Nsid(nsid) => Some(nsid.clone()),
                Collection::Any => None,
            })
            .collect::<Option<Vec<_>>>()
            .and_then(NonEmptySet::new)
            .map_or(Self::Any, Self::Listed)
    }

    fn values(&self) -> Vec<&str> {
        match self {
            Self::Declared => Vec::new(),
            Self::Any => vec!["*"],
            Self::Listed(nsids) => nsids.iter().map(|nsid| nsid.as_str()).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceWrites {
    pub verbs: NonEmptySet<SpaceWriteVerb>,
    pub collections: SpaceCollections,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceRecordAccess {
    Read(SpaceReadLevel, Option<SpaceWrites>),
    WriteOnly(SpaceWrites),
}

impl SpaceRecordAccess {
    fn from_actions(
        actions: &NonEmptySet<SpaceAction>,
        collections: SpaceCollections,
    ) -> Option<Self> {
        let (reads, verbs): (Vec<_>, Vec<_>) =
            actions.iter().copied().map(SpaceAction::split).unzip();
        let writes = NonEmptySet::new(verbs.into_iter().flatten())
            .map(|verbs| SpaceWrites { verbs, collections });
        match (
            reads.into_iter().flatten().reduce(SpaceReadLevel::widest),
            writes,
        ) {
            (Some(level), writes) => Some(Self::Read(level, writes)),
            (None, Some(writes)) => Some(Self::WriteOnly(writes)),
            (None, None) => None,
        }
    }

    pub fn writes(&self) -> Option<&SpaceWrites> {
        match self {
            Self::Read(_, writes) => writes.as_ref(),
            Self::WriteOnly(writes) => Some(writes),
        }
    }

    pub fn actions(&self) -> impl Iterator<Item = SpaceAction> + '_ {
        let read = match self {
            Self::Read(level, _) => Some(SpaceAction::Read(*level)),
            Self::WriteOnly(_) => None,
        };
        let verbs = self
            .writes()
            .into_iter()
            .flat_map(|writes| writes.verbs.iter());
        read.into_iter()
            .chain(verbs.copied().map(SpaceAction::Write))
    }

    fn has_default_actions(&self) -> bool {
        NonEmptySet::new(self.actions()) == Some(SpaceAction::defaults())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpaceManageAction {
    Create,
    Update,
    Delete,
}

impl SpaceManageAction {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceScope {
    pub space_type: ScopeSpaceType,
    pub authority: SpaceAuthority,
    pub skey: ScopeSkey,
    pub access: SpaceRecordAccess,
    pub manage: Option<NonEmptySet<SpaceManageAction>>,
}

impl SpaceScope {
    fn action_values(&self) -> Vec<&'static str> {
        self.access.actions().map(SpaceAction::as_str).collect()
    }

    fn param_groups(&self, actions: Vec<&'static str>) -> [(&'static str, Vec<&str>); 5] {
        let authority =
            (self.authority != SpaceAuthority::WHEN_OMITTED).then_some(self.authority.as_str());
        let skey = (self.skey != ScopeSkey::WHEN_OMITTED).then_some(self.skey.as_str());
        let collections = self
            .access
            .writes()
            .map(|writes| writes.collections.values());
        let manage = self.manage.iter().flat_map(NonEmptySet::iter);
        [
            ("authority", authority.into_iter().collect()),
            ("skey", skey.into_iter().collect()),
            ("collection", collections.unwrap_or_default()),
            ("action", actions),
            ("manage", manage.map(SpaceManageAction::as_str).collect()),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    Atproto,
    Transition(Transition),
    Repo(RepoScope),
    Blob(BlobScope),
    Rpc(RpcScope),
    Account(AccountScope),
    Identity(IdentityScope),
    Include(IncludeScope),
    Space(Box<SpaceScope>),
}

impl Scope {
    pub fn repo(action: RepoAction, collection: &Nsid) -> Self {
        Self::Repo(RepoScope::new(
            NonEmptySet::of(Collection::Nsid(collection.clone())),
            NonEmptySet::of(action),
        ))
    }

    pub fn repo_any(actions: NonEmptySet<RepoAction>) -> Self {
        Self::Repo(RepoScope::new(NonEmptySet::of(Collection::Any), actions))
    }

    pub fn blob_any() -> Self {
        Self::Blob(BlobScope::new(NonEmptySet::of(Accept(
            Accept::ANY.to_string(),
        ))))
    }

    pub fn blob(mime: &str) -> Option<Self> {
        let essence = mime.split(';').next().unwrap_or(mime).trim();
        Accept::parse_str(essence).map(|accept| Self::Blob(BlobScope::new(NonEmptySet::of(accept))))
    }

    pub fn rpc(aud: &str, lxm: &Nsid) -> Option<Self> {
        let aud = DidRef::new(aud).ok()?;
        RpcScope::new(NonEmptySet::of(Lxm::Nsid(lxm.clone())), Audience::Did(aud)).map(Self::Rpc)
    }

    pub fn account(attr: AccountAttr, action: AccountAction) -> Self {
        Self::Account(AccountScope::new(attr, NonEmptySet::of(action)))
    }

    pub fn identity(attr: IdentityAttr) -> Self {
        Self::Identity(IdentityScope::new(attr))
    }
}

fn invalid(param: &'static str, value: &str) -> ParseFailure {
    ParseFailure::InvalidValue {
        param,
        value: value.to_string(),
    }
}

fn parse_values<T: Ord>(
    raw: Vec<String>,
    param: &'static str,
    parse: fn(&str) -> Option<T>,
) -> Result<NonEmptySet<T>, ParseFailure> {
    let values = raw
        .iter()
        .map(|value| parse(value).ok_or_else(|| invalid(param, value)))
        .collect::<Result<Vec<T>, ParseFailure>>()?;
    NonEmptySet::new(values).ok_or(ParseFailure::MissingParam(param))
}

fn parse_optional<T>(
    raw: Option<String>,
    param: &'static str,
    parse: fn(&str) -> Option<T>,
) -> Result<Option<T>, ParseFailure> {
    raw.map(|value| parse(&value).ok_or_else(|| invalid(param, &value)))
        .transpose()
}

fn parse_value<T>(
    raw: Option<String>,
    param: &'static str,
    parse: fn(&str) -> Option<T>,
) -> Result<T, ParseFailure> {
    parse_optional(raw, param, parse)?.ok_or(ParseFailure::MissingParam(param))
}

fn parse_scope(text: &str) -> Result<Scope, ParseFailure> {
    let mut syntax = ScopeSyntax::parse(text)?;
    let scope = match syntax.prefix {
        "atproto" => Scope::Atproto,
        "transition" => Scope::Transition(parse_value(
            syntax.positional(),
            "transition",
            Transition::parse_str,
        )?),
        "repo" => {
            let collections = syntax
                .multi("collection")?
                .ok_or(ParseFailure::MissingParam("collection"))?;
            let actions = match syntax.named_multi("action") {
                Some(raw) => parse_values(raw, "action", RepoAction::parse_str)?,
                None => RepoAction::all(),
            };
            Scope::Repo(RepoScope::new(
                parse_values(collections, "collection", Collection::parse_str)?,
                actions,
            ))
        }
        "blob" => {
            let accept = syntax
                .multi("accept")?
                .ok_or(ParseFailure::MissingParam("accept"))?;
            Scope::Blob(BlobScope::new(parse_values(
                accept,
                "accept",
                Accept::parse_str,
            )?))
        }
        "rpc" => {
            let lxm = syntax
                .multi("lxm")?
                .ok_or(ParseFailure::MissingParam("lxm"))?;
            let aud = parse_value(syntax.named_single("aud")?, "aud", Audience::parse_str)?;
            RpcScope::new(parse_values(lxm, "lxm", Lxm::parse_str)?, aud)
                .map(Scope::Rpc)
                .ok_or(ParseFailure::RpcTooBroad)?
        }
        "account" => {
            let attr = parse_value(syntax.single("attr")?, "attr", AccountAttr::parse_str)?;
            let actions = match syntax.named_multi("action") {
                Some(raw) => parse_values(raw, "action", AccountAction::parse_str)?,
                None => NonEmptySet::of(AccountAction::Read),
            };
            Scope::Account(AccountScope::new(attr, actions))
        }
        "identity" => Scope::Identity(IdentityScope::new(parse_value(
            syntax.single("attr")?,
            "attr",
            IdentityAttr::parse_str,
        )?)),
        "include" => {
            let nsid = parse_value(syntax.single("nsid")?, "nsid", |s| Nsid::new(s).ok())?;
            let aud = parse_optional(syntax.named_single("aud")?, "aud", |s| DidRef::new(s).ok())?;
            Scope::Include(IncludeScope::new(nsid, aud))
        }
        "space" => {
            let space_type = parse_value(
                syntax.single("spaceType")?,
                "spaceType",
                ScopeSpaceType::parse_str,
            )?;
            let raw_authority = syntax.named_single("authority")?;
            let authority = parse_optional(raw_authority, "authority", SpaceAuthority::parse_str)?
                .unwrap_or(SpaceAuthority::WHEN_OMITTED);
            let skey = parse_optional(syntax.named_single("skey")?, "skey", ScopeSkey::parse_str)?
                .unwrap_or(ScopeSkey::WHEN_OMITTED);
            let collections = syntax
                .named_multi("collection")
                .map(|raw| parse_values(raw, "collection", Collection::parse_str))
                .transpose()?
                .map_or(SpaceCollections::Declared, |listed| {
                    SpaceCollections::from_collections(&listed)
                });
            let actions = match syntax.named_multi("action") {
                Some(raw) => parse_values(raw, "action", SpaceAction::parse_str)?,
                None => SpaceAction::defaults(),
            };
            let access = SpaceRecordAccess::from_actions(&actions, collections)
                .ok_or(ParseFailure::MissingParam("action"))?;
            let manage = syntax
                .named_multi("manage")
                .map(|raw| parse_values(raw, "manage", SpaceManageAction::parse_str))
                .transpose()?;

            Scope::Space(Box::new(SpaceScope {
                space_type,
                authority,
                skey,
                access,
                manage,
            }))
        }
        _ => return Err(ParseFailure::UnknownResource),
    };
    syntax.finish()?;
    Ok(scope)
}

impl FromStr for Scope {
    type Err = ScopeParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_scope(s).map_err(|reason| ScopeParseError {
            raw: s.to_string(),
            reason,
        })
    }
}

fn positional_or_named<'a, T: Ord>(
    values: &'a NonEmptySet<T>,
    name: &'static str,
    as_str: fn(&T) -> &str,
) -> (Option<&'a str>, Vec<(&'static str, &'a str)>) {
    match values.single() {
        Some(value) => (Some(as_str(value)), Vec::new()),
        None => (
            None,
            values.iter().map(|value| (name, as_str(value))).collect(),
        ),
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Atproto => f.write_str("atproto"),
            Self::Transition(transition) => {
                write_scope(f, "transition", Some(transition.as_str()), &[])
            }
            Self::Repo(repo) => {
                let (positional, mut params) =
                    positional_or_named(&repo.collections, "collection", Collection::as_str);
                if repo.actions != RepoAction::all() {
                    params.extend(
                        repo.actions
                            .iter()
                            .map(|action| ("action", action.as_str())),
                    );
                }
                write_scope(f, "repo", positional, &params)
            }
            Self::Blob(blob) => {
                let (positional, params) =
                    positional_or_named(&blob.accept, "accept", Accept::as_str);
                write_scope(f, "blob", positional, &params)
            }
            Self::Rpc(rpc) => {
                let (positional, mut params) = positional_or_named(&rpc.lxm, "lxm", Lxm::as_str);
                params.push(("aud", rpc.aud.as_str()));
                write_scope(f, "rpc", positional, &params)
            }
            Self::Account(account) => {
                let params: Vec<(&str, &str)> = account
                    .actions
                    .iter()
                    .filter(|action| **action != AccountAction::Read)
                    .map(|action| ("action", action.as_str()))
                    .collect();
                write_scope(f, "account", Some(account.attr.as_str()), &params)
            }
            Self::Identity(identity) => {
                write_scope(f, "identity", Some(identity.attr.as_str()), &[])
            }
            Self::Include(include) => {
                let params: Vec<(&str, &str)> = include
                    .aud
                    .iter()
                    .map(|aud| ("aud", aud.as_str()))
                    .collect();
                write_scope(f, "include", Some(include.nsid.as_str()), &params)
            }
            Self::Space(space) => {
                let actions = (!space.access.has_default_actions()).then(|| space.action_values());
                let params: Vec<(&str, &str)> = space
                    .param_groups(actions.unwrap_or_default())
                    .into_iter()
                    .flat_map(|(name, values)| values.into_iter().map(move |value| (name, value)))
                    .collect();
                write_scope(f, "space", Some(space.space_type.as_str()), &params)
            }
        }
    }
}

// So is this scope work unnecessary? overkill? feels kinda satisfying but I get why we wouldn't need it.

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeLine {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScopeDisplay {
    pub resource: &'static str,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    pub lines: Vec<ScopeLine>,
}

fn dotted_label(text: &str) -> (Option<String>, String) {
    match text.rsplit_once('.') {
        Some((authority, name)) => (Some(authority.to_string()), name.to_string()),
        None => (None, text.to_string()),
    }
}

impl Scope {
    fn resource(&self) -> &'static str {
        match self {
            Self::Atproto => "atproto",
            Self::Transition(_) => "transition",
            Self::Repo(_) => "repo",
            Self::Blob(_) => "blob",
            Self::Rpc(_) => "rpc",
            Self::Account(_) => "account",
            Self::Identity(_) => "identity",
            Self::Include(_) => "include",
            Self::Space(_) => "space",
        }
    }

    pub fn display(&self) -> ScopeDisplay {
        let (name, prefix, tag, lines): (String, Option<String>, Option<String>, Vec<ScopeLine>) =
            match self {
                Self::Atproto => (
                    "atproto".to_string(),
                    None,
                    None,
                    vec![ScopeLine {
                        name: "atproto".to_string(),
                        tag: None,
                    }],
                ),
                Self::Transition(transition) => (
                    transition.as_str().to_string(),
                    None,
                    None,
                    vec![ScopeLine {
                        name: format!("transition:{}", transition.as_str()),
                        tag: None,
                    }],
                ),
                Self::Repo(repo) => {
                    let tag = Some(
                        repo.actions()
                            .iter()
                            .map(RepoAction::as_str)
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                    let (prefix, name) = match repo.collections().single() {
                        Some(Collection::Nsid(nsid)) => dotted_label(nsid.as_str()),
                        _ => (
                            None,
                            repo.collections()
                                .iter()
                                .map(Collection::as_str)
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    };
                    (
                        name,
                        prefix,
                        tag.clone(),
                        repo.collections()
                            .iter()
                            .map(|collection| ScopeLine {
                                name: format!("repo:{}", collection.as_str()),
                                tag: tag.clone(),
                            })
                            .collect(),
                    )
                }
                Self::Rpc(rpc) => {
                    let tag = Some(format!("aud={}", rpc.aud().as_str()));
                    let (prefix, name) = match rpc.lxm().single() {
                        Some(Lxm::Nsid(nsid)) => dotted_label(nsid.as_str()),
                        _ => (
                            None,
                            rpc.lxm()
                                .iter()
                                .map(Lxm::as_str)
                                .collect::<Vec<_>>()
                                .join(", "),
                        ),
                    };
                    (
                        name,
                        prefix,
                        tag.clone(),
                        rpc.lxm()
                            .iter()
                            .map(|lxm| ScopeLine {
                                name: format!("rpc:{}", lxm.as_str()),
                                tag: tag.clone(),
                            })
                            .collect(),
                    )
                }
                Self::Blob(blob) => (
                    blob.accept()
                        .iter()
                        .map(Accept::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                    None,
                    None,
                    blob.accept()
                        .iter()
                        .map(|accept| ScopeLine {
                            name: format!("blob:{}", accept.as_str()),
                            tag: None,
                        })
                        .collect(),
                ),
                Self::Account(account) => {
                    let tag = Some(
                        if account.actions().contains(&AccountAction::Manage) {
                            "manage"
                        } else {
                            "read"
                        }
                        .to_string(),
                    );
                    (
                        account.attr().as_str().to_string(),
                        None,
                        tag.clone(),
                        vec![ScopeLine {
                            name: format!("account:{}", account.attr().as_str()),
                            tag,
                        }],
                    )
                }
                Self::Identity(identity) => (
                    identity.attr().as_str().to_string(),
                    None,
                    None,
                    vec![ScopeLine {
                        name: format!("identity:{}", identity.attr().as_str()),
                        tag: None,
                    }],
                ),
                Self::Include(include) => {
                    let tag = include.aud().map(ToString::to_string);
                    (
                        include.nsid().to_string(),
                        None,
                        tag.clone(),
                        vec![ScopeLine {
                            name: format!("include:{}", include.nsid()),
                            tag,
                        }],
                    )
                }
                Self::Space(space) => {
                    let (prefix, name) = match &space.space_type {
                        ScopeSpaceType::Any => (None, "*".to_string()),
                        ScopeSpaceType::Type(space_type) => dotted_label(space_type.as_str()),
                    };
                    let tag = Some(
                        space
                            .param_groups(space.action_values())
                            .into_iter()
                            .filter(|(_, values)| !values.is_empty())
                            .map(|(name, values)| format!("{name}={}", values.join(", ")))
                            .collect::<Vec<_>>()
                            .join("; "),
                    );
                    (
                        name,
                        prefix,
                        tag.clone(),
                        vec![ScopeLine {
                            name: format!("space:{}", space.space_type.as_str()),
                            tag,
                        }],
                    )
                }
            };
        ScopeDisplay {
            resource: self.resource(),
            name,
            prefix,
            tag,
            lines,
        }
    }
}

impl Serialize for Scope {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displaying_will_prep_consent_rows() {
        let repo: Scope = "repo:org.tangled.feed.star".parse().unwrap();
        let display = repo.display();
        assert_eq!(display.resource, "repo");
        assert_eq!(display.name, "star");
        assert_eq!(display.prefix.as_deref(), Some("org.tangled.feed"));
        assert_eq!(display.tag.as_deref(), Some("create, update, delete"));
        assert_eq!(
            display.lines,
            vec![ScopeLine {
                name: "repo:org.tangled.feed.star".to_string(),
                tag: Some("create, update, delete".to_string()),
            }]
        );

        let wildcard: Scope =
            "repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post&action=create"
                .parse()
                .unwrap();
        let display = wildcard.display();
        assert_eq!(display.name, "app.bsky.feed.like, app.bsky.feed.post");
        assert_eq!(display.prefix, None);
        assert_eq!(display.tag.as_deref(), Some("create"));
        assert_eq!(display.lines.len(), 2);

        let rpc: Scope = "rpc:org.tangled.repo.createRepo?aud=*".parse().unwrap();
        let display = rpc.display();
        assert_eq!(display.name, "createRepo");
        assert_eq!(display.prefix.as_deref(), Some("org.tangled.repo"));
        assert_eq!(display.tag.as_deref(), Some("aud=*"));

        let account: Scope = "account:email?action=read&action=manage".parse().unwrap();
        let display = account.display();
        assert_eq!(display.name, "email");
        assert_eq!(display.tag.as_deref(), Some("manage"));
    }

    const CASES: &[(&str, Option<&str>)] = &[
        ("atproto", Some("atproto")),
        ("transition:generic", Some("transition:generic")),
        ("transition:chat.bsky", Some("transition:chat.bsky")),
        ("transition:email", Some("transition:email")),
        ("repo:*", Some("repo:*")),
        ("repo:app.bsky.feed.post", Some("repo:app.bsky.feed.post")),
        (
            "repo:app.bsky.feed.post?action=create",
            Some("repo:app.bsky.feed.post?action=create"),
        ),
        (
            "repo:app.bsky.feed.post?action=delete&action=create",
            Some("repo:app.bsky.feed.post?action=create&action=delete"),
        ),
        (
            "repo:app.bsky.feed.post?action=create&action=create",
            Some("repo:app.bsky.feed.post?action=create"),
        ),
        (
            "repo:app.example.profile?action=create&action=update&action=delete",
            Some("repo:app.example.profile"),
        ),
        (
            "repo?collection=app.bsky.feed.post",
            Some("repo:app.bsky.feed.post"),
        ),
        (
            "repo?collection=app.bsky.feed.post&collection=app.bsky.feed.like&action=create",
            Some("repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post&action=create"),
        ),
        (
            "repo?collection=*&collection=app.bsky.feed.post",
            Some("repo:*"),
        ),
        ("repo:app.bsky.feed.post?", Some("repo:app.bsky.feed.post")),
        (
            "repo:app.bsky.feed.post?action=create&",
            Some("repo:app.bsky.feed.post?action=create"),
        ),
        ("repo:app.bsky.feed%2Epost", Some("repo:app.bsky.feed.post")),
        (
            "repo:app.bsky.feed.post?%61ction=create",
            Some("repo:app.bsky.feed.post?action=create"),
        ),
        ("blob:*/*", Some("blob:*/*")),
        ("blob:image/png", Some("blob:image/png")),
        ("blob:image/*", Some("blob:image/*")),
        ("blob:IMAGE/PNG", Some("blob:image/png")),
        ("blob:image/svg+xml", Some("blob:image/svg+xml")),
        (
            "blob?accept=video/*&accept=text/html",
            Some("blob?accept=text/html&accept=video/*"),
        ),
        ("blob?accept=image/png&accept=image/*", Some("blob:image/*")),
        ("blob?accept=image/png&accept=*/*", Some("blob:*/*")),
        (
            "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview",
            Some("rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview"),
        ),
        (
            "rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app#bsky_appview",
            Some("rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app%23bsky_appview"),
        ),
        (
            "rpc:app.bsky.feed.getTimeline?aud=did%3Aweb%3Aapi.bsky.app",
            Some("rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app"),
        ),
        (
            "rpc:app.example.moderation.createReport?aud=*",
            Some("rpc:app.example.moderation.createReport?aud=*"),
        ),
        (
            "rpc?lxm=*&aud=did:web:api.example.com%23svc_appview",
            Some("rpc:*?aud=did:web:api.example.com%23svc_appview"),
        ),
        (
            "rpc?lxm=app.bsky.feed.getTimeline&lxm=app.bsky.feed.getFeed&aud=*",
            Some("rpc?lxm=app.bsky.feed.getFeed&lxm=app.bsky.feed.getTimeline&aud=*"),
        ),
        (
            "rpc?lxm=*&lxm=app.bsky.feed.getFeed&aud=did:web:a.example",
            Some("rpc:*?aud=did:web:a.example"),
        ),
        ("account:email", Some("account:email")),
        ("account:email?action=read", Some("account:email")),
        (
            "account:email?action=read&action=manage",
            Some("account:email?action=manage"),
        ),
        (
            "account:repo?action=manage",
            Some("account:repo?action=manage"),
        ),
        (
            "account?action=manage&attr=repo",
            Some("account:repo?action=manage"),
        ),
        ("account:status", Some("account:status")),
        (
            "account:passkey?action=manage",
            Some("account:passkey?action=manage"),
        ),
        ("account:*?action=manage", Some("account:*?action=manage")),
        ("identity:handle", Some("identity:handle")),
        ("identity:*", Some("identity:*")),
        ("identity:*?", Some("identity:*")),
        ("identity?attr=handle", Some("identity:handle")),
        (
            "include:app.bsky.authFullApp",
            Some("include:app.bsky.authFullApp"),
        ),
        (
            "include?nsid=app.bsky.authFullApp",
            Some("include:app.bsky.authFullApp"),
        ),
        (
            "include:app.example.authFull?aud=did:web:api.example.com%23svc_chat",
            Some("include:app.example.authFull?aud=did:web:api.example.com%23svc_chat"),
        ),
        ("space:com.example.forum", Some("space:com.example.forum")),
        (
            "space:com.example.forum?authority=self&skey=*",
            Some("space:com.example.forum"),
        ),
        (
            "space:com.example.forum?authority=did:plc:abc&skey=main&collection=com.example.post&action=create&manage=update",
            Some(
                "space:com.example.forum?authority=did:plc:abc&skey=main&collection=com.example.post&action=create&manage=update",
            ),
        ),
        (
            "space:com.example.forum?action=delete&action=read&action=create&action=update",
            Some("space:com.example.forum"),
        ),
        (
            "space:*?authority=*&action=read_self",
            Some("space:*?authority=*&action=read_self"),
        ),
        ("space?spaceType=*&authority=*", Some("space:*?authority=*")),
        (
            "space:*?authority=*&action=create&manage=create",
            Some("space:*?authority=*&action=create&manage=create"),
        ),
        (
            "space:*?collection=com.example.post&action=create",
            Some("space:*?collection=com.example.post&action=create"),
        ),
        (
            "space:com.example.forum?action=read_self&action=read",
            Some("space:com.example.forum?action=read"),
        ),
        (
            "space:com.example.forum?action=read&collection=com.example.post",
            Some("space:com.example.forum?action=read"),
        ),
        ("repo", None),
        ("repo:", None),
        ("repo:?", None),
        ("repo?", None),
        ("repo:app.bsky.*", None),
        ("repo:nodots", None),
        ("repo:app.bsky.feed.post?action=read", None),
        ("repo:app.bsky.feed.post?action=", None),
        ("repo:app.bsky.feed.post?action", None),
        ("repo:app.bsky.feed.post?actionn=create", None),
        ("repo:com.example.record?collection=com.example.other", None),
        ("repo:app.bsky.feed.post?action=%FF", None),
        ("blob", None),
        ("blob:", None),
        ("blob:image", None),
        ("blob:*/png", None),
        ("blob:image/p*ng", None),
        ("blob:image/png?accept=*/*", None),
        ("blob?accept=", None),
        ("rpc", None),
        ("rpc:*", None),
        ("rpc:*?aud=*", None),
        ("rpc?aud=*", None),
        ("rpc:app.bsky.feed.getTimeline", None),
        ("rpc:app.bsky.*?aud=*", None),
        (
            "rpc:app.bsky.feed.getTimeline?aud=did:web:a.example&aud=did:web:b.example",
            None,
        ),
        ("rpc:app.bsky.feed.getTimeline?aud=notadid", None),
        (
            "rpc:app.bsky.feed.getTimeline?lxm=app.bsky.feed.getFeed&aud=*",
            None,
        ),
        ("account", None),
        ("account:bogus", None),
        ("account:email?action=bogus", None),
        ("account:email?attr=repo", None),
        ("account?attr=email&attr=repo", None),
        ("identity", None),
        ("identity:bogus", None),
        ("identity:handle?action=manage", None),
        ("include", None),
        ("include:nodots", None),
        ("include:app.bsky.authFullApp?aud=*", None),
        (
            "include:app.bsky.authFullApp?aud=did:web:a.example&aud=did:web:b.example",
            None,
        ),
        ("space", None),
        ("space:com.example.forum?authority=self&authority=*", None),
        ("space:com.example.forum?skey=main&skey=other", None),
        ("space:com.example.forum?spaceType=com.example.forum", None),
        ("atproto:extra", None),
        ("atproto?x=y", None),
        ("transition", None),
        ("transition:bogus", None),
        ("transition:generic?x=y", None),
        ("blobbity:image/png", None),
        ("repository:app.bsky.feed.post", None),
        ("resource", None),
        ("resource:positional?key=val", None),
        ("resource:positional&thing?key=val", None),
        ("service:did:web:com.example#type?key=val", None),
        ("resource:", None),
        ("resource:?", None),
        ("resource:&", None),
        ("resource?", None),
        ("resource:positional?key=québec", None),
        ("emoji:☺️", None),
    ];

    #[test]
    fn scope_strings_parse_to_their_canonical_text_or_are_rejected() {
        CASES.iter().for_each(|(input, expected)| {
            let parsed = input.parse::<Scope>().ok();
            let written = parsed.as_ref().map(ToString::to_string);

            assert_eq!(written.as_deref(), *expected, "{input}");
            assert_eq!(
                written.and_then(|text| text.parse::<Scope>().ok()),
                parsed,
                "{input} does not survive being written and parsed again"
            );
        });
    }
}
