use crate::scope::Scope;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseFailure {
    #[error("unknown resource")]
    UnknownResource,
    #[error("parameter is not written as name=value")]
    MalformedParam,
    #[error("invalid percent-encoding")]
    InvalidEncoding,
    #[error("unknown parameter `{0}`")]
    UnknownParam(String),
    #[error("parameter `{0}` given more than once")]
    RepeatedParam(&'static str),
    #[error("`{0}` given both positionally and by name")]
    PositionalAndNamed(&'static str),
    #[error("unexpected positional value")]
    UnexpectedPositional,
    #[error("missing `{0}`")]
    MissingParam(&'static str),
    #[error("invalid value `{value}` for `{param}`")]
    InvalidValue { param: &'static str, value: String },
    #[error("`lxm` and `aud` cannot both be wildcards")]
    RpcTooBroad,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid scope `{raw}`: {reason}")]
pub struct ScopeParseError {
    pub raw: String,
    pub reason: ParseFailure,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the `atproto` scope is required")]
pub struct MissingAtproto;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Insufficient scope: requires {required}")]
pub struct InsufficientScope {
    pub required: Scope,
}
