use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tranquil_pds::types::Did;

pub const EMAIL_UPDATE_TTL: Duration = Duration::from_secs(30 * 60);

pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[derive(Serialize, Deserialize)]
pub struct PendingEmailUpdate {
    pub new_email: String,
    pub token_hash: String,
    pub authorized: bool,
}

pub async fn get_pending_email_update(
    cache: &dyn tranquil_pds::cache::Cache,
    did: &Did,
) -> Option<PendingEmailUpdate> {
    cache
        .get(&tranquil_pds::cache_keys::email_update_key(did))
        .await
        .and_then(|json| serde_json::from_str(&json).ok())
}
