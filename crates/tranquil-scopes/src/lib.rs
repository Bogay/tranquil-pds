mod bundle;
mod covers;
mod definitions;
mod delegation;
mod error;
mod scope;
mod scope_set;
mod set;
mod syntax;

pub use bundle::{BundlePermission, expand_bundle};
pub use definitions::{
    SCOPE_DEFINITIONS, ScopeDefinition, format_scope_for_display, get_required_scopes,
    get_scope_definition, is_valid_scope,
};
pub use delegation::{Coverage, DelegationScope, DelegationScopeSet};
pub use error::{InsufficientScope, MissingAtproto, ParseFailure, ScopeParseError};
pub use scope::{
    Accept, AccountAction, AccountAttr, AccountScope, Audience, BlobScope, Collection,
    IdentityAttr, IdentityScope, IncludeScope, Lxm, RepoAction, RepoScope, RpcScope, Scope,
    ScopeDisplay, ScopeLine, ScopeSkey, ScopeSpaceType, SpaceAction, SpaceAuthority,
    SpaceCollections, SpaceManageAction, SpaceReadLevel, SpaceRecordAccess, SpaceScope,
    SpaceWriteVerb, SpaceWrites, Transition,
};
pub use scope_set::{Authority, ResolvedScopeSet, ScopeSet};
pub use set::NonEmptySet;
