pub mod client;
pub mod db;
pub mod permission_set_fetch;
pub mod permission_set_resolver;
pub mod scopes;
pub mod verify;

pub fn db_err_to_oauth(err: tranquil_db_traits::DbError) -> OAuthError {
    tracing::error!("Database error in OAuth flow: {}", err);
    OAuthError::ServerError("An internal error occurred".to_string())
}

pub use tranquil_oauth::{
    AuthFlow, AuthFlowWithUser, AuthStage, AuthorizationCode, AuthorizationRequestParameters,
    AuthorizationServerMetadata, AuthorizedClientData, ClientAuth, ClientMetadata,
    ClientMetadataCache, CodeChallengeMethod, DPOP_JTI_RETENTION_SECS, DPoPJwk, DPoPProofHeader,
    DPoPProofPayload, DPoPVerifier, DPoPVerifyResult, DeviceData, DeviceId, FlowAuthenticated,
    FlowAuthorized, FlowExpired, FlowNotAuthenticated, FlowNotAuthorized, FlowPending,
    JwkPublicKey, Jwks, OAuthClientMetadata, OAuthError, ParResponse, Prompt,
    ProtectedResourceMetadata, REGISTRATION_FLOW_EXTENDED_EXPIRY_SECS, RefreshToken,
    RefreshTokenState, RequestData, RequestId, ResponseMode, ResponseType, SessionId, TokenData,
    TokenId, TokenRequest, TokenResponse, VerifiedClientAuth, compute_access_token_hash,
    compute_jwk_thumbprint, compute_pkce_challenge, verify_client_auth,
};

pub use permission_set_resolver::resolve_bundles;
pub use scopes::{AccountAction, AccountAttr, RepoAction, Scope, ScopeSet};
pub use verify::{
    OAuthAuthError, OAuthUser, VerifyResult, generate_dpop_nonce, verify_oauth_access_token,
};
