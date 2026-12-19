use crate::provision::generate_kem_key;
use base64::Engine;
use k256::SecretKey;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use serde_json::json;
use tranquil_pds::api::error::{ApiError, DbResultExt};
use tranquil_pds::plc::{
    PlcError, PlcOpOrTombstone, authorized_signer, create_update_op, sign_operation,
};
use tranquil_pds::types::Did;
use tranquil_types::KemDidKey;

pub fn create_self_hosted_did_web(handle: &str) -> Result<Did, ApiError> {
    if !tranquil_pds::util::is_self_hosted_did_web_enabled() {
        return Err(ApiError::SelfHostedDidWebDisabled);
    }
    let encoded_handle = handle.replace(':', "%3A");
    Did::new(format!("did:web:{}", encoded_handle))
        .map_err(|_| ApiError::InvalidHandle(Some("Handle is not a valid did:web".into())))
}

#[derive(Debug)]
pub enum KeyError {
    InvalidKeyLength,
    MissingCoordinate,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidKeyLength => write!(f, "invalid key length"),
            Self::MissingCoordinate => write!(f, "missing elliptic curve coordinate"),
        }
    }
}

impl std::error::Error for KeyError {}

pub fn get_jwk(key_bytes: &[u8]) -> Result<serde_json::Value, KeyError> {
    let secret_key = SecretKey::from_slice(key_bytes).map_err(|_| KeyError::InvalidKeyLength)?;
    let public_key = secret_key.public_key();
    let encoded = public_key.to_encoded_point(false);
    let x = encoded.x().ok_or(KeyError::MissingCoordinate)?;
    let y = encoded.y().ok_or(KeyError::MissingCoordinate)?;
    let x_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(x);
    let y_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(y);
    Ok(json!({
        "kty": "EC",
        "crv": "secp256k1",
        "x": x_b64,
        "y": y_b64
    }))
}

pub fn get_public_key_multibase(key_bytes: &[u8]) -> Result<String, KeyError> {
    let secret_key = SecretKey::from_slice(key_bytes).map_err(|_| KeyError::InvalidKeyLength)?;
    let public_key = secret_key.public_key();
    let compressed = public_key.to_encoded_point(true);
    let compressed_bytes = compressed.as_bytes();
    let mut multicodec_key = vec![0xe7, 0x01];
    multicodec_key.extend_from_slice(compressed_bytes);
    Ok(format!("z{}", bs58::encode(&multicodec_key).into_string()))
}

#[derive(Debug, thiserror::Error)]
pub enum DidWebVerifyError {
    #[error("Invalid did:web format")]
    InvalidFormat,
    #[error("Invalid DID path for this PDS. Expected {0}")]
    InvalidPath(String),
    #[error(
        "External did:web requires a pre-reserved signing key. Call com.atproto.server.reserveSigningKey first, configure your DID document with the returned key, then provide the signingKey in createAccount."
    )]
    MissingSigningKey,
    #[error("Failed to fetch DID doc: {0}")]
    FetchFailed(String),
    #[error("Invalid DID document: {0}")]
    InvalidDocument(String),
    #[error("DID document does not list this PDS ({0}) as AtprotoPersonalDataServer")]
    PdsNotListed(String),
    #[error(
        "DID document verification key does not match reserved signing key. Expected publicKeyMultibase: {0}"
    )]
    KeyMismatch(String),
    #[error("Invalid signing key format")]
    InvalidSigningKey,
}

pub async fn verify_did_web(
    did: &str,
    hostname: &str,
    handle: &str,
    expected_signing_key: Option<&Did>,
) -> Result<(), DidWebVerifyError> {
    let hostname_for_handles = hostname.split(':').next().unwrap_or(hostname);
    let subdomain_host = format!("{}.{}", handle, hostname_for_handles);
    let encoded_subdomain = subdomain_host.replace(':', "%3A");
    let expected_subdomain_did = format!("did:web:{}", encoded_subdomain);
    if did == expected_subdomain_did {
        return Ok(());
    }
    let expected_prefix = if hostname.contains(':') {
        format!("did:web:{}", hostname.replace(':', "%3A"))
    } else {
        format!("did:web:{}", hostname)
    };
    if did.starts_with(&expected_prefix) {
        let suffix = &did[expected_prefix.len()..];
        let expected_suffix = format!(":u:{}", handle);
        return if suffix == expected_suffix {
            Ok(())
        } else {
            Err(DidWebVerifyError::InvalidPath(expected_suffix))
        };
    }
    let expected_signing_key = expected_signing_key.ok_or(DidWebVerifyError::MissingSigningKey)?;
    let parts: Vec<&str> = did.split(':').collect();
    if parts.len() < 3 || parts[0] != "did" || parts[1] != "web" {
        return Err(DidWebVerifyError::InvalidFormat);
    }
    let domain_segment = parts[2];
    let domain = domain_segment.replace("%3A", ":");
    let scheme = if domain.starts_with("localhost") || domain.starts_with("127.0.0.1") {
        "http"
    } else {
        "https"
    };
    let url = if parts.len() == 3 {
        format!("{}://{}/.well-known/did.json", scheme, domain)
    } else {
        let path = parts[3..].join("/");
        format!("{}://{}/{}/did.json", scheme, domain, path)
    };
    let client = tranquil_pds::api::proxy_client::did_resolution_client();
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| DidWebVerifyError::FetchFailed(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(DidWebVerifyError::FetchFailed(format!(
            "HTTP {}",
            resp.status()
        )));
    }
    let doc: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| DidWebVerifyError::InvalidDocument(e.to_string()))?;
    let services = doc["service"]
        .as_array()
        .ok_or(DidWebVerifyError::InvalidDocument(
            "No services found".to_string(),
        ))?;
    let pds_endpoint = tranquil_config::get().server.public_url();
    let has_valid_service = services.iter().any(|s| {
        s["type"] == tranquil_pds::plc::ServiceType::Pds.as_str()
            && s["serviceEndpoint"] == pds_endpoint
    });
    if !has_valid_service {
        return Err(DidWebVerifyError::PdsNotListed(pds_endpoint));
    }
    let verification_methods =
        doc["verificationMethod"]
            .as_array()
            .ok_or(DidWebVerifyError::InvalidDocument(
                "No verificationMethod found".to_string(),
            ))?;
    let expected_multibase = expected_signing_key
        .strip_prefix("did:key:")
        .ok_or(DidWebVerifyError::InvalidSigningKey)?;
    let did_prefixed_key_id = format!("{}#atproto", did);
    let has_matching_key = verification_methods.iter().any(|vm| {
        let is_atproto_method = vm["id"]
            .as_str()
            .is_some_and(|id| id == "#atproto" || id == did_prefixed_key_id);
        is_atproto_method
            && vm["publicKeyMultibase"]
                .as_str()
                .is_some_and(|pk| pk == expected_multibase)
    });
    if !has_matching_key {
        return Err(DidWebVerifyError::KeyMismatch(
            expected_multibase.to_string(),
        ));
    }
    Ok(())
}

pub async fn update_plc_handle(
    state: &tranquil_pds::state::AppState,
    did: &tranquil_pds::types::Did,
    new_handle: &tranquil_pds::types::Handle,
) -> Result<(), ApiError> {
    if !did.as_str().starts_with("did:plc:") {
        return Ok(());
    }
    let user_row = state
        .repos
        .user
        .get_user_with_key_by_did(did)
        .await
        .log_db_err("fetching signing key for handle update")?
        .ok_or(ApiError::InternalError(Some(
            "User signing key not found".into(),
        )))?;
    let key_bytes =
        tranquil_pds::config::decrypt_key(&user_row.key_bytes, user_row.encryption_version)
            .map_err(|e| {
                // Lewis' version of Matrix notification
                tracing::error!("Failed to decrypt user key for handle update: {}", e);
                ApiError::InternalError(None)
            })?;
    let signing_key = k256::ecdsa::SigningKey::from_slice(&key_bytes).map_err(|e| {
        tracing::error!("Failed to create signing key for handle update: {:?}", e);
        ApiError::InternalError(None)
    })?;
    let plc_client = state.plc_client();
    let last_op = plc_client.get_last_op(did).await.map_err(ApiError::from)?;
    if last_op.is_tombstone() {
        return Err(ApiError::from(PlcError::Tombstoned));
    }
    let signer = authorized_signer(&last_op, &signing_key).map_err(ApiError::from)?;
    let new_also_known_as = vec![format!("at://{}", new_handle)];
    let update_op = create_update_op(&last_op, None, None, Some(new_also_known_as), None)
        .map_err(ApiError::from)?;
    let signed_op = sign_operation(&update_op, signer).map_err(ApiError::from)?;
    plc_client
        .send_operation(did, &signed_op)
        .await
        .map_err(ApiError::from)?;
    Ok(())
}

pub async fn publish_kem_key(
    state: &tranquil_pds::state::AppState,
    did: &tranquil_pds::types::Did,
    kem_key: &KemDidKey,
) -> Result<(), ApiError> {
    let user = state
        .repos
        .user
        .get_with_key_by_did(did)
        .await
        .log_db_err("fetching signing key for kem key publish")?
        .ok_or(ApiError::InternalError(Some(
            "User signing key not found".into(),
        )))?;

    let key_bytes = tranquil_pds::config::decrypt_key(&user.key_bytes, user.encryption_version)
        .map_err(|e| {
            tracing::error!("Failed to decrypt user key for kem key publish: {}", e);
            ApiError::InternalError(None)
        })?;

    let signing_key = k256::ecdsa::SigningKey::from_slice(&key_bytes).map_err(|e| {
        tracing::error!("Failed to create signing key for kem key publish: {:?}", e);
        ApiError::InternalError(None)
    })?;

    let plc_client = state.plc_client();
    let last_op = plc_client.get_last_op(did).await.map_err(ApiError::from)?;
    // Filter out identities that we can't do this for, like deleted ones or ones
    // that we don't have a signing key for.
    let op = match &last_op {
        PlcOpOrTombstone::Operation(op) if !last_op.is_tombstone() => op,
        _ => return Ok(()),
    };
    let Ok(signer) = authorized_signer(&last_op, &signing_key) else {
        return Ok(());
    };
    let mut verification_methods = op.verification_methods.clone();
    verification_methods.insert("atproto_kem".to_string(), kem_key.as_str().to_string());
    let update_op = create_update_op(&last_op, None, Some(verification_methods), None, None)
        .map_err(ApiError::from)?;
    let signed_op = sign_operation(&update_op, signer).map_err(ApiError::from)?;
    plc_client
        .send_operation(did, &signed_op)
        .await
        .map_err(ApiError::from)?;
    if let Err(e) =
        tranquil_pds::repo_ops::sequence_identity_event(state, did, Some(&user.handle)).await
    {
        tracing::warn!(
            "Failed to sequence identity event for kem key publish: {}",
            e
        );
    }

    let _ = state
        .cache
        .delete(&tranquil_pds::cache_keys::plc_doc_key(did))
        .await;
    let _ = state
        .cache
        .delete(&tranquil_pds::cache_keys::plc_data_key(did))
        .await;
    if state.did_resolver.refresh_did(did).await.is_err() {
        tracing::warn!(did = %did, "Failed to refresh DID cache after kem key publish");
    }

    Ok(())
}

pub async fn add_missing_kem_key(
    state: &tranquil_pds::state::AppState,
    user_id: uuid::Uuid,
    did: &Did,
) -> Result<(), ApiError> {
    let user_repo = &state.repos.user;
    if user_repo
        .is_account_migrated(did)
        .await
        .log_db_err("failed to read migration status")?
    {
        return Ok(());
    }
    if user_repo
        .get_user_kem_key_by_id(user_id)
        .await
        .log_db_err("failed to read kem key")?
        .is_some()
    {
        return Ok(());
    }
    let kem_key = generate_kem_key()?;

    // yoohoo! jola dev! ova here!
    if did.is_plc() {
        publish_kem_key(state, did, &kem_key.public_key).await?;
    }
    user_repo
        .insert_user_kem_key(
            user_id,
            &kem_key.key.key_bytes,
            kem_key.key.encryption_version,
        )
        .await
        .log_db_err("failed to store kem key")
}
