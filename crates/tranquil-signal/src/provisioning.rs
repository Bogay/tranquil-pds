use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::task::{Context, ready};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use futures::Stream;
use http::Method;
use presage::libsignal_service::{
    configuration::{Endpoint, SignalServers},
    libsignal_account_keys::AccountEntropyPool,
    master_key::MasterKey,
    pre_keys::{KyberPreKeyEntity, PreKeysStore, SignedPreKeyEntity},
    prelude::{
        ProfileKey, ProtobufMessage, PushService, ServiceError,
        phonenumber::{self, PhoneNumber},
    },
    proto::{ProvisionEnvelope, ProvisionMessage, ProvisioningAddress, WebSocketResponseMessage},
    protocol::{
        DeviceId, E164, GenericSignedPreKey, IdentityKey, IdentityKeyPair, KeyPair, KyberPreKeyId,
        KyberPreKeyRecord, PrivateKey, PublicKey, SignalProtocolError, SignedPreKeyId,
        SignedPreKeyRecord, Timestamp, kem,
    },
    provisioning::{ProvisioningCipher, ProvisioningError as CipherError},
    push_service::{HttpAuth, HttpAuthOverride, linking::LinkCapabilities as BaseCapabilities},
    utils::{BASE64_RELAXED, serde_device_id},
    websocket::{SignalRequestStream, SignalWebSocket, Unidentified},
};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use tranquil_comms::signal::DeviceName;
use url::Url;
use uuid::Uuid;

use crate::registration::{
    AccountKind, RegistrationId, RegistrationStateStore, SignalPassword, SignalRegistration,
};

const PROVISIONING_CAPABILITIES: &str = "nopni,nopni2";
pub(crate) const USER_AGENT: &str = concat!("tranquil-pds-", env!("CARGO_PKG_VERSION"));

#[derive(Debug, thiserror::Error)]
pub enum ProvisioningError {
    #[error("store: {0}")]
    Store(String),
    #[error("signal service: {0}")]
    Service(#[from] ServiceError),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Signal returned HTTP {status} when linking: {body}")]
    LinkFailed { status: u16, body: String },
    #[error("unexpected provisioning frame: {verb} {path}")]
    UnexpectedFrame { verb: String, path: String },
    #[error("malformed provisioning envelope")]
    MalformedEnvelope,
    #[error("provisioning cipher: {0}")]
    Cipher(#[from] CipherError),
    #[error("invalid provision message: {0}")]
    InvalidProvisionMessage(&'static str),
    #[error("{0}")]
    Protocol(&'static str),
}

fn store_error(error: impl std::error::Error) -> ProvisioningError {
    ProvisioningError::Store(error.to_string())
}

pub(crate) fn now_millis() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
}

fn decrypt_envelope(
    cipher: &ProvisioningCipher,
    envelope: ProvisionEnvelope,
) -> Result<ProvisionMessage, ProvisioningError> {
    let has_parts = envelope.public_key.is_some()
        && envelope
            .body
            .as_ref()
            .is_some_and(|b| b.len() >= 1 + 16 + 32);
    if !has_parts {
        return Err(ProvisioningError::MalformedEnvelope);
    }
    Ok(cipher.decrypt(envelope)?)
}

async fn next_put<M: ProtobufMessage + Default, T>(
    ws: &mut SignalWebSocket<Unidentified>,
    expected: &str,
    parse: impl FnOnce(M) -> Result<T, ProvisioningError>,
) -> Result<T, ProvisioningError> {
    let (request, responder) = poll_fn(|cx| {
        let waker = cx.waker().clone();
        let mut fut = pin!(ws.with_request_stream(|stream: &mut SignalRequestStream| {
            Pin::new(stream).poll_next(&mut Context::from_waker(&waker))
        }));
        ready!(fut.as_mut().poll(cx))
    })
    .await
    .ok_or(ProvisioningError::Protocol(
        "provisioning socket closed before device linked",
    ))?;
    if request.verb.as_deref() != Some("PUT") || request.path.as_deref() != Some(expected) {
        return Err(ProvisioningError::UnexpectedFrame {
            verb: request.verb.unwrap_or_default(),
            path: request.path.unwrap_or_default(),
        });
    }
    let body = request
        .body
        .as_deref()
        .ok_or(ProvisioningError::Protocol("invalid protobuf"))?;
    let parsed =
        parse(M::decode(body).map_err(|_| ProvisioningError::Protocol("invalid protobuf"))?)?;
    responder
        .send(WebSocketResponseMessage {
            id: request.id,
            status: Some(200),
            message: Some("OK".into()),
            ..Default::default()
        })
        .map_err(|_| ProvisioningError::Protocol("websocket frame handler gone"))?;
    Ok(parsed)
}

fn provisioning_url(address: &str, public_key: &[u8]) -> Url {
    let mut url = Url::parse("sgnl://linkdevice").expect("valid URL literal");
    url.query_pairs_mut()
        .append_pair("uuid", address)
        .append_pair("pub_key", &BASE64_RELAXED.encode(public_key))
        .append_pair("capabilities", PROVISIONING_CAPABILITIES);
    url
}

enum ProvisionedIdentity {
    Classic {
        phone_number: PhoneNumber,
        aci: Option<Uuid>,
        pni_keys: IdentityKeyPair,
    },
    Numberless {
        aci: Uuid,
    },
}

struct ProvisionedAccount {
    identity: ProvisionedIdentity,
    aci_keys: IdentityKeyPair,
    profile_key: [u8; 32],
    provisioning_code: String,
    account_entropy_pool: Option<AccountEntropyPool>,
}

fn parse_optional_key_pair(
    public: Option<&[u8]>,
    private: Option<&[u8]>,
    err: &'static str,
) -> Result<Option<IdentityKeyPair>, ProvisioningError> {
    let invalid = ProvisioningError::InvalidProvisionMessage;
    match (
        public.filter(|k| !k.is_empty()),
        private.filter(|k| !k.is_empty()),
    ) {
        (Some(pub_k), Some(priv_k)) => {
            let public = PublicKey::deserialize(pub_k).map_err(|_| invalid(err))?;
            let private = PrivateKey::deserialize(priv_k).map_err(|_| invalid(err))?;
            (private.public_key().map_err(|_| invalid(err))? == public)
                .then(|| IdentityKeyPair::new(IdentityKey::new(public), private))
                .ok_or_else(|| invalid(err))
                .map(Some)
        }
        (None, None) => Ok(None),
        _ => Err(invalid(err)),
    }
}

fn parse_non_empty<T: AsRef<[u8]>, U>(
    value: Option<T>,
    parse: impl FnOnce(T) -> Result<U, ProvisioningError>,
) -> Result<Option<U>, ProvisioningError> {
    value
        .filter(|v| !v.as_ref().is_empty())
        .map(parse)
        .transpose()
}

fn parse_provision_message(
    message: ProvisionMessage,
) -> Result<ProvisionedAccount, ProvisioningError> {
    let invalid = ProvisioningError::InvalidProvisionMessage;

    let aci_keys = parse_optional_key_pair(
        message.aci_identity_key_public.as_deref(),
        message.aci_identity_key_private.as_deref(),
        "invalid ACI identity keys",
    )?
    .ok_or_else(|| invalid("missing ACI identity keys"))?;

    let pni_keys = parse_optional_key_pair(
        message.pni_identity_key_public.as_deref(),
        message.pni_identity_key_private.as_deref(),
        "invalid PNI identity keys",
    )?;

    let phone_number = parse_non_empty(message.number, |n| {
        n.parse::<E164>()
            .ok()
            .and_then(|e| phonenumber::parse(None, e.to_string()).ok())
            .ok_or(invalid("bad phone number"))
    })?;
    let aci_bin = parse_non_empty(message.aci_binary, |b| {
        Uuid::from_slice(&b).map_err(|_| invalid("bad ACI binary"))
    })?;
    let aci_str = parse_non_empty(message.aci, |s| {
        Uuid::parse_str(&s).map_err(|_| invalid("bad ACI UUID"))
    })?;
    let aci = match (aci_bin, aci_str) {
        (Some(bin), Some(text)) if bin != text => return Err(invalid("mismatched ACI")),
        (Some(u), _) | (None, Some(u)) if u.is_nil() => return Err(invalid("nil ACI UUID")),
        (Some(u), _) | (None, Some(u)) => Some(u),
        (None, None) => None,
    };

    let identity = match (phone_number, pni_keys, aci) {
        (Some(phone_number), Some(pni_keys), aci) => ProvisionedIdentity::Classic {
            phone_number,
            aci,
            pni_keys,
        },
        (None, None, Some(aci)) => ProvisionedIdentity::Numberless { aci },
        (None, None, None) => return Err(invalid("numberless account without ACI")),
        (Some(_), None, _) => return Err(invalid("missing PNI identity keys")),
        (None, Some(_), _) => return Err(invalid("PNI identity keys on numberless account")),
    };

    let profile_key = message
        .profile_key
        .ok_or_else(|| invalid("missing profile key"))?
        .try_into()
        .map_err(|_| invalid("bad profile key"))?;
    let provisioning_code = message
        .provisioning_code
        .filter(|c| !c.is_empty())
        .ok_or_else(|| invalid("missing provisioning code"))?;
    let account_entropy_pool = parse_non_empty(message.account_entropy_pool, |p| {
        p.parse::<AccountEntropyPool>()
            .map_err(|_| invalid("bad account entropy pool"))
    })?;

    Ok(ProvisionedAccount {
        identity,
        aci_keys,
        profile_key,
        provisioning_code,
        account_entropy_pool,
    })
}

async fn generate_identity_pre_keys<P: PreKeysStore, R: Rng + CryptoRng>(
    store: &mut P,
    csprng: &mut R,
    identity: &IdentityKeyPair,
    now: Timestamp,
) -> Result<(SignedPreKeyEntity, KyberPreKeyEntity), SignalProtocolError> {
    let signed_id = SignedPreKeyId::from(store.next_signed_pre_key_id().await?);
    let pair = KeyPair::generate(csprng);
    let sig = identity
        .private_key()
        .calculate_signature(&pair.public_key.serialize(), csprng)?;
    let signed = SignedPreKeyRecord::new(signed_id, now, &pair, &sig);
    store.save_signed_pre_key(signed_id, &signed).await?;

    let pq_id = KyberPreKeyId::from(store.next_pq_pre_key_id().await?);
    let pq = KyberPreKeyRecord::generate(kem::KeyType::Kyber1024, pq_id, identity.private_key())?;
    store.store_last_resort_kyber_pre_key(pq_id, &pq).await?;

    Ok((
        SignedPreKeyEntity::try_from(&signed)?,
        KyberPreKeyEntity::try_from(&pq)?,
    ))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkCapabilities {
    #[serde(flatten)]
    base: BaseCapabilities,
    optional_phone_number: bool,
}

impl Default for LinkCapabilities {
    fn default() -> Self {
        Self {
            base: BaseCapabilities::default(),
            optional_phone_number: true,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkAccountAttributes {
    fetches_messages: bool,
    name: String,
    registration_id: RegistrationId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pni_registration_id: Option<RegistrationId>,
    capabilities: LinkCapabilities,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PniLinkKeys {
    pni_signed_pre_key: SignedPreKeyEntity,
    pni_pq_last_resort_pre_key: KyberPreKeyEntity,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LinkRequest {
    verification_code: String,
    account_attributes: LinkAccountAttributes,
    aci_signed_pre_key: SignedPreKeyEntity,
    aci_pq_last_resort_pre_key: KyberPreKeyEntity,
    #[serde(flatten)]
    pni: Option<PniLinkKeys>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkResponse {
    uuid: Uuid,
    #[serde(default)]
    pni: Option<Uuid>,
    #[serde(with = "serde_device_id")]
    device_id: DeviceId,
}

fn account_kind_from_response(
    identity: &ProvisionedIdentity,
    response: &LinkResponse,
    pni_registration_id: Option<RegistrationId>,
) -> Result<AccountKind, ProvisioningError> {
    let invalid = ProvisioningError::InvalidProvisionMessage;
    match (identity, response.pni.filter(|pni| !pni.is_nil())) {
        (_, _) if response.uuid.is_nil() => Err(invalid("nil link ACI")),
        (
            ProvisionedIdentity::Classic { aci: Some(aci), .. }
            | ProvisionedIdentity::Numberless { aci },
            _,
        ) if *aci != response.uuid => Err(invalid("mismatched link ACI")),
        (ProvisionedIdentity::Classic { phone_number, .. }, Some(pni)) => {
            Ok(AccountKind::Classic {
                phone_number: phone_number.clone(),
                pni,
                pni_registration_id,
            })
        }
        (ProvisionedIdentity::Classic { .. }, None) => Err(invalid("missing link PNI")),
        (ProvisionedIdentity::Numberless { .. }, None) => Ok(AccountKind::Numberless),
        (ProvisionedIdentity::Numberless { .. }, Some(_)) => Err(invalid("unexpected link PNI")),
    }
}

async fn persist_registration<S: RegistrationStateStore>(
    store: &mut S,
    account: &ProvisionedAccount,
    registration: &SignalRegistration,
) -> Result<(), S::StateStoreError> {
    store.set_aci_identity_key_pair(account.aci_keys).await?;
    if let ProvisionedIdentity::Classic { pni_keys, .. } = &account.identity {
        store.set_pni_identity_key_pair(*pni_keys).await?;
    }
    let aep = account.account_entropy_pool.as_ref();
    store.store_account_entropy_pool(aep).await?;
    let master_key = aep.and_then(|p| MasterKey::from_slice(&p.derive_svr_key()).ok());
    store.store_master_key(master_key.as_ref()).await?;
    store.save_registration(registration).await
}

pub async fn link_device<S: RegistrationStateStore>(
    store: &mut S,
    servers: SignalServers,
    device_name: DeviceName,
    on_url: impl FnOnce(Url) -> bool,
) -> Result<SignalRegistration, ProvisioningError> {
    store.clear().await.map_err(store_error)?;
    let result = provision(store, servers, device_name, on_url).await;
    if result.is_err() && store.clear().await.is_err() {
        tracing::warn!("signal store in a dirty stinky state after failed signal link");
    }
    result
}

async fn provision<S: RegistrationStateStore>(
    store: &mut S,
    servers: SignalServers,
    device_name: DeviceName,
    on_url: impl FnOnce(Url) -> bool,
) -> Result<SignalRegistration, ProvisioningError> {
    let mut csprng = rand::rng();
    let password = SignalPassword::generate(&mut csprng);
    let mut push_service = PushService::new(servers, None, USER_AGENT);
    let cipher = ProvisioningCipher::from_key_pair(KeyPair::generate(&mut csprng));

    let mut ws = push_service
        .ws(
            "/v1/websocket/provisioning/",
            "/v1/keepalive/provisioning",
            &[],
            None,
        )
        .await?;

    let address =
        next_put(&mut ws, "/v1/address", |addr: ProvisioningAddress| {
            addr.address.filter(|s| !s.is_empty()).ok_or(
                ProvisioningError::InvalidProvisionMessage("missing provisioning address"),
            )
        })
        .await?;
    if !on_url(provisioning_url(&address, &cipher.public_key().serialize())) {
        return Err(ProvisioningError::Protocol(
            "failed to give provisioning URL",
        ));
    }

    let account = next_put(&mut ws, "/v1/message", |env: ProvisionEnvelope| {
        parse_provision_message(decrypt_envelope(&cipher, env)?)
    })
    .await?;

    let now = Timestamp::from_epoch_millis(now_millis().ok_or(ProvisioningError::Protocol(
        "system clock is before Unix epoch",
    ))?);
    let registration_id = RegistrationId::generate(&mut csprng);
    let (aci_signed_pre_key, aci_pq_last_resort_pre_key) = generate_identity_pre_keys(
        &mut store.aci_protocol_store(),
        &mut csprng,
        &account.aci_keys,
        now,
    )
    .await
    .map_err(store_error)?;

    let (pni_registration_id, pni) = match &account.identity {
        ProvisionedIdentity::Classic { pni_keys, .. } => {
            let (pni_signed_pre_key, pni_pq_last_resort_pre_key) = generate_identity_pre_keys(
                &mut store.pni_protocol_store(),
                &mut csprng,
                pni_keys,
                now,
            )
            .await
            .map_err(store_error)?;
            (
                Some(RegistrationId::generate(&mut csprng)),
                Some(PniLinkKeys {
                    pni_signed_pre_key,
                    pni_pq_last_resort_pre_key,
                }),
            )
        }
        ProvisionedIdentity::Numberless { .. } => (None, None),
    };

    let device_name = device_name.into_inner();
    let encrypted_device_name = presage::libsignal_service::encrypt_device_name(
        &mut csprng,
        &device_name,
        account.aci_keys.identity_key(),
    )
    .map_err(store_error)?;

    let request = LinkRequest {
        verification_code: account.provisioning_code.clone(),
        account_attributes: LinkAccountAttributes {
            fetches_messages: true,
            name: BASE64_RELAXED.encode(ProtobufMessage::encode_to_vec(&encrypted_device_name)),
            registration_id,
            pni_registration_id,
            capabilities: LinkCapabilities::default(),
        },
        aci_signed_pre_key,
        aci_pq_last_resort_pre_key,
        pni,
    };

    let username = match &account.identity {
        ProvisionedIdentity::Classic { phone_number, .. } => phone_number.to_string(),
        ProvisionedIdentity::Numberless { aci } => aci.to_string(),
    };
    let response = push_service
        .request(
            Method::PUT,
            Endpoint::service("/v1/devices/link"),
            HttpAuthOverride::Identified(HttpAuth {
                username,
                password: password.as_str().to_owned(),
            }),
        )?
        .json(&request)
        .send()
        .await
        .map_err(ServiceError::from)?;
    let status = response.status();
    let body = response.text().await.map_err(ServiceError::from)?;
    if !status.is_success() {
        return Err(ProvisioningError::LinkFailed {
            status: status.as_u16(),
            body,
        });
    }
    let link_response: LinkResponse = serde_json::from_str(&body)?;
    let kind = account_kind_from_response(&account.identity, &link_response, pni_registration_id)?;

    let registration = SignalRegistration {
        signal_servers: servers,
        device_name: Some(device_name),
        aci: link_response.uuid,
        kind,
        password,
        device_id: link_response.device_id,
        registration_id,
        profile_key: ProfileKey::create(account.profile_key),
    };

    persist_registration(store, &account, &registration)
        .await
        .map_err(store_error)?;
    Ok(registration)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_bytes() -> (Vec<u8>, Vec<u8>) {
        let pair = KeyPair::generate(&mut rand::rng());
        (
            pair.public_key.serialize().to_vec(),
            pair.private_key.serialize().to_vec(),
        )
    }

    fn msg_with(edit: impl FnOnce(&mut ProvisionMessage)) -> ProvisionMessage {
        let (pub_k, priv_k) = key_bytes();
        let mut msg = ProvisionMessage {
            aci: Some(Uuid::new_v4().to_string()),
            aci_identity_key_public: Some(pub_k),
            aci_identity_key_private: Some(priv_k),
            profile_key: Some(vec![0x42; 32]),
            provisioning_code: Some("code".into()),
            ..Default::default()
        };
        edit(&mut msg);
        msg
    }

    #[test]
    fn provision_message_must_have_valid_identity_fields() {
        let (pni_pub, pni_priv) = key_bytes();
        let (other_pub, _) = key_bytes();

        assert!(matches!(
            parse_provision_message(msg_with(|_| {})).unwrap().identity,
            ProvisionedIdentity::Numberless { .. }
        ));
        assert!(matches!(
            parse_provision_message(msg_with(|m| {
                m.number = Some("+15550100".into());
                m.pni_identity_key_public = Some(pni_pub.clone());
                m.pni_identity_key_private = Some(pni_priv.clone());
            }))
            .unwrap()
            .identity,
            ProvisionedIdentity::Classic { .. }
        ));
        assert!(matches!(
            parse_provision_message(msg_with(|m| {
                m.aci = Some(String::new());
                m.aci_binary = Some(Uuid::new_v4().into_bytes().to_vec());
                m.pni_identity_key_public = Some(Vec::new());
                m.pni_identity_key_private = Some(Vec::new());
            }))
            .unwrap()
            .identity,
            ProvisionedIdentity::Numberless { .. }
        ));

        fn expect_err(edit: impl FnOnce(&mut ProvisionMessage), expected: &str) {
            assert!(matches!(
                parse_provision_message(msg_with(edit)),
                Err(ProvisioningError::InvalidProvisionMessage(r)) if r == expected
            ));
        }
        expect_err(|m| m.aci = None, "numberless account without ACI");
        expect_err(|m| m.aci = Some(Uuid::nil().to_string()), "nil ACI UUID");
        expect_err(
            |m| m.aci_binary = Some(Uuid::new_v4().into_bytes().to_vec()),
            "mismatched ACI",
        );
        expect_err(
            |m| m.aci_identity_key_private = None,
            "invalid ACI identity keys",
        );
        expect_err(
            |m| m.aci_identity_key_public = Some(other_pub),
            "invalid ACI identity keys",
        );
        expect_err(
            |m| {
                m.pni_identity_key_public = Some(pni_pub);
                m.pni_identity_key_private = Some(pni_priv);
            },
            "PNI identity keys on numberless account",
        );
        expect_err(
            |m| m.number = Some("+15550100".into()),
            "missing PNI identity keys",
        );
        expect_err(|m| m.number = Some("+1".into()), "bad phone number");
    }

    #[test]
    fn link_response_must_match_provisioned_identity() {
        let (aci, other, pni) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let reg_id = Some(RegistrationId::try_from(7).unwrap());
        let classic = ProvisionedIdentity::Classic {
            phone_number: phonenumber::parse(None, "+15550100").unwrap(),
            aci: Some(aci),
            pni_keys: IdentityKeyPair::generate(&mut rand::rng()),
        };
        let numberless = ProvisionedIdentity::Numberless { aci };
        let resp = |uuid, pni| LinkResponse {
            uuid,
            pni,
            device_id: DeviceId::new(2).unwrap(),
        };

        assert!(matches!(
            account_kind_from_response(&classic, &resp(aci, Some(pni)), reg_id).unwrap(),
            AccountKind::Classic { pni: got, .. } if got == pni
        ));
        assert!(matches!(
            account_kind_from_response(&numberless, &resp(aci, None), None).unwrap(),
            AccountKind::Numberless
        ));

        let expect_err = |id, uuid, pni, pni_reg, expected| {
            let r = resp(uuid, pni);
            assert!(matches!(
                account_kind_from_response(id, &r, pni_reg),
                Err(ProvisioningError::InvalidProvisionMessage(reason)) if reason == expected
            ));
        };
        expect_err(&numberless, Uuid::nil(), None, None, "nil link ACI");
        expect_err(&numberless, other, None, None, "mismatched link ACI");
        expect_err(&classic, other, Some(pni), reg_id, "mismatched link ACI");
        expect_err(&classic, aci, None, reg_id, "missing link PNI");
        expect_err(&classic, aci, Some(Uuid::nil()), reg_id, "missing link PNI");
        expect_err(&numberless, aci, Some(pni), None, "unexpected link PNI");
    }

    #[test]
    fn malformed_envelope_should_fail_to_decrypt() {
        let cipher = ProvisioningCipher::from_key_pair(KeyPair::generate(&mut rand::rng()));
        let check = |public_key, body| {
            assert!(matches!(
                decrypt_envelope(&cipher, ProvisionEnvelope { public_key, body }),
                Err(ProvisioningError::MalformedEnvelope)
            ));
        };
        check(None, Some(vec![1; 64]));
        check(Some(vec![0x05; 33]), Some(vec![1; 48]));
    }

    #[test]
    fn nopni_capabilities_should_reach_provisioning_url() {
        let url = provisioning_url("8f14e45f-ceea-467f-a8ff-9f28a34a1e5b.2", &[0x05u8; 33]);
        assert_eq!(
            url.as_str(),
            "sgnl://linkdevice?uuid=8f14e45f-ceea-467f-a8ff-9f28a34a1e5b.2&pub_key=BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUF&capabilities=nopni%2Cnopni2"
        );
    }

    #[test]
    fn numberless_link_request_should_flatten_pre_keys_and_omit_pni() {
        let request = LinkRequest {
            verification_code: "code".into(),
            account_attributes: LinkAccountAttributes {
                fetches_messages: true,
                name: "name".into(),
                registration_id: RegistrationId::try_from(7).unwrap(),
                pni_registration_id: None,
                capabilities: LinkCapabilities::default(),
            },
            aci_signed_pre_key: SignedPreKeyEntity {
                key_id: 1,
                public_key: vec![1],
                signature: vec![2],
            },
            aci_pq_last_resort_pre_key: KyberPreKeyEntity {
                key_id: 2,
                public_key: vec![1],
                signature: vec![2],
            },
            pni: None,
        };
        assert_eq!(
            serde_json::to_value(&request).unwrap(),
            serde_json::json!({
                "verificationCode": "code",
                "accountAttributes": {
                    "fetchesMessages": true,
                    "name": "name",
                    "registrationId": 7,
                    "capabilities": {
                        "spqr": true,
                        "attachmentBackfill": false,
                        "usernameChangeSyncMessage": true,
                        "optionalPhoneNumber": true
                    }
                },
                "aciSignedPreKey": { "keyId": 1, "publicKey": "AQ==", "signature": "Ag==" },
                "aciPqLastResortPreKey": { "keyId": 2, "publicKey": "AQ==", "signature": "Ag==" }
            })
        );
    }
}
