use std::marker::PhantomData;
use std::ops::Deref;

use axum::response::{IntoResponse, Response};

use crate::api::error::ApiError;
use crate::oauth::scopes::{AccountAction, AccountAttr, IdentityAttr, RepoAction, Scope};
use crate::types::{Did, Nsid};

use super::AuthenticatedUser;

#[derive(Debug, Clone)]
pub struct PrincipalDid(Did);

impl PrincipalDid {
    pub fn as_did(&self) -> &Did {
        &self.0
    }

    pub fn into_did(self) -> Did {
        self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Deref for PrincipalDid {
    type Target = Did;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Did> for PrincipalDid {
    fn as_ref(&self) -> &Did {
        &self.0
    }
}

impl std::fmt::Display for PrincipalDid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone)]
pub struct ControllerDid(Did);

impl ControllerDid {
    pub fn as_did(&self) -> &Did {
        &self.0
    }

    pub fn into_did(self) -> Did {
        self.0
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Deref for ControllerDid {
    type Target = Did;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<Did> for ControllerDid {
    fn as_ref(&self) -> &Did {
        &self.0
    }
}

impl std::fmt::Display for ControllerDid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug)]
pub struct ScopeVerificationError {
    message: String,
}

impl ScopeVerificationError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for ScopeVerificationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for ScopeVerificationError {}

impl IntoResponse for ScopeVerificationError {
    fn into_response(self) -> Response {
        ApiError::InsufficientScope(Some(self.message)).into_response()
    }
}

mod private {
    pub trait Sealed {}
    pub trait RepoScopeSealed {}
    pub trait BlobScopeSealed {}
}

pub trait ScopeAction: private::Sealed {}

pub trait RepoScopeAction: ScopeAction + private::RepoScopeSealed {}

pub trait BlobScopeAction: ScopeAction + private::BlobScopeSealed {}

pub struct RepoCreate;
pub struct RepoUpdate;
pub struct RepoDelete;
pub struct RepoUpsert;
pub struct BlobUpload;
pub struct RpcCall;
pub struct AccountRead;
pub struct AccountManage;
pub struct IdentityAccess;

impl private::Sealed for RepoCreate {}
impl private::Sealed for RepoUpdate {}
impl private::Sealed for RepoDelete {}
impl private::Sealed for RepoUpsert {}
impl private::Sealed for BlobUpload {}
impl private::Sealed for RpcCall {}
impl private::Sealed for AccountRead {}
impl private::Sealed for AccountManage {}
impl private::Sealed for IdentityAccess {}

impl private::RepoScopeSealed for RepoCreate {}
impl private::RepoScopeSealed for RepoUpdate {}
impl private::RepoScopeSealed for RepoDelete {}
impl private::RepoScopeSealed for RepoUpsert {}

impl private::BlobScopeSealed for BlobUpload {}

impl ScopeAction for RepoCreate {}
impl ScopeAction for RepoUpdate {}
impl ScopeAction for RepoDelete {}
impl ScopeAction for RepoUpsert {}
impl ScopeAction for BlobUpload {}
impl ScopeAction for RpcCall {}
impl ScopeAction for AccountRead {}
impl ScopeAction for AccountManage {}
impl ScopeAction for IdentityAccess {}

impl RepoScopeAction for RepoCreate {}
impl RepoScopeAction for RepoUpdate {}
impl RepoScopeAction for RepoDelete {}
impl RepoScopeAction for RepoUpsert {}

impl BlobScopeAction for BlobUpload {}

pub struct ScopeVerified<'a, A: ScopeAction> {
    user: &'a AuthenticatedUser,
    _action: PhantomData<A>,
}

impl<'a, A: ScopeAction> ScopeVerified<'a, A> {
    pub fn user(&self) -> &AuthenticatedUser {
        self.user
    }

    pub fn principal_did(&self) -> PrincipalDid {
        PrincipalDid(self.user.did.clone())
    }

    pub fn controller_did(&self) -> Option<ControllerDid> {
        self.user.controller_did.clone().map(ControllerDid)
    }

    pub fn is_admin(&self) -> bool {
        self.user.is_admin
    }
}

pub struct BatchWriteScopes<'a> {
    user: &'a AuthenticatedUser,
    has_creates: bool,
    has_updates: bool,
    has_deletes: bool,
}

impl<'a> BatchWriteScopes<'a> {
    pub fn principal_did(&self) -> PrincipalDid {
        PrincipalDid(self.user.did.clone())
    }

    pub fn controller_did(&self) -> Option<ControllerDid> {
        self.user.controller_did.clone().map(ControllerDid)
    }

    pub fn user(&self) -> &AuthenticatedUser {
        self.user
    }

    pub fn has_creates(&self) -> bool {
        self.has_creates
    }

    pub fn has_updates(&self) -> bool {
        self.has_updates
    }

    pub fn has_deletes(&self) -> bool {
        self.has_deletes
    }
}

pub fn verify_batch_write_scopes<'a, T, C, F>(
    auth: &'a impl VerifyScope,
    writes: &[T],
    get_collection: F,
    classify: C,
) -> Result<BatchWriteScopes<'a>, ScopeVerificationError>
where
    F: Fn(&T) -> &Nsid,
    C: Fn(&T) -> WriteOpKind,
{
    use std::collections::BTreeSet;

    let required: BTreeSet<(RepoAction, &Nsid)> = writes
        .iter()
        .map(|write| (classify(write).action(), get_collection(write)))
        .collect();

    let user = auth.as_ref();
    required
        .iter()
        .try_for_each(|(action, collection)| require(user, &Scope::repo(*action, collection)))?;

    let has = |action: RepoAction| required.iter().any(|(a, _)| *a == action);
    Ok(BatchWriteScopes {
        user,
        has_creates: has(RepoAction::Create),
        has_updates: has(RepoAction::Update),
        has_deletes: has(RepoAction::Delete),
    })
}

#[derive(Clone, Copy)]
pub enum WriteOpKind {
    Create,
    Update,
    Delete,
}

impl WriteOpKind {
    fn action(self) -> RepoAction {
        match self {
            Self::Create => RepoAction::Create,
            Self::Update => RepoAction::Update,
            Self::Delete => RepoAction::Delete,
        }
    }
}

fn require(user: &AuthenticatedUser, required: &Scope) -> Result<(), ScopeVerificationError> {
    user.require_scope(required)
        .map_err(|e| ScopeVerificationError::new(e.to_string()))
}

fn verified<A: ScopeAction>(user: &AuthenticatedUser) -> ScopeVerified<'_, A> {
    ScopeVerified {
        user,
        _action: PhantomData,
    }
}

pub trait VerifyScope: AsRef<AuthenticatedUser> {
    fn verify_repo_create(
        &self,
        collection: &Nsid,
    ) -> Result<ScopeVerified<'_, RepoCreate>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::repo(RepoAction::Create, collection))?;
        Ok(verified(user))
    }

    fn verify_repo_update(
        &self,
        collection: &Nsid,
    ) -> Result<ScopeVerified<'_, RepoUpdate>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::repo(RepoAction::Update, collection))?;
        Ok(verified(user))
    }

    fn verify_repo_delete(
        &self,
        collection: &Nsid,
    ) -> Result<ScopeVerified<'_, RepoDelete>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::repo(RepoAction::Delete, collection))?;
        Ok(verified(user))
    }

    fn verify_repo_upsert(
        &self,
        collection: &Nsid,
    ) -> Result<ScopeVerified<'_, RepoUpsert>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::repo(RepoAction::Create, collection))?;
        require(user, &Scope::repo(RepoAction::Update, collection))?;
        Ok(verified(user))
    }

    fn verify_blob_upload(
        &self,
        mime_type: &str,
    ) -> Result<ScopeVerified<'_, BlobUpload>, ScopeVerificationError> {
        let user = self.as_ref();
        if user.scope.is_none() {
            return Ok(verified(user));
        }
        let required = Scope::blob(mime_type).ok_or_else(|| {
            ScopeVerificationError::new(format!("`{mime_type}` is not a MIME type"))
        })?;
        require(user, &required)?;
        Ok(verified(user))
    }

    fn verify_account_read(
        &self,
        attr: AccountAttr,
    ) -> Result<ScopeVerified<'_, AccountRead>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::account(attr, AccountAction::Read))?;
        Ok(verified(user))
    }

    fn verify_account_manage(
        &self,
        attr: AccountAttr,
    ) -> Result<ScopeVerified<'_, AccountManage>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::account(attr, AccountAction::Manage))?;
        Ok(verified(user))
    }

    fn verify_identity(
        &self,
        attr: IdentityAttr,
    ) -> Result<ScopeVerified<'_, IdentityAccess>, ScopeVerificationError> {
        let user = self.as_ref();
        require(user, &Scope::identity(attr))?;
        Ok(verified(user))
    }
}
