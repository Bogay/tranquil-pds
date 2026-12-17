use std::borrow::Cow;
use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use presage::libsignal_service::{
    configuration::SignalServers,
    prelude::{ProfileKey, phonenumber::PhoneNumber},
    protocol::{DeviceId, SignalProtocolError},
    push_service::DEFAULT_DEVICE_ID,
    utils::serde_device_id,
};
use presage::manager::RegistrationData;
use presage::store::Store;
use rand::distr::{Alphanumeric, SampleString};
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

pub trait RegistrationStateStore: Store {
    fn load_registration(
        &self,
    ) -> impl Future<Output = Result<Option<SignalRegistration>, Self::StateStoreError>> + Send;

    fn save_registration(
        &mut self,
        registration: &SignalRegistration,
    ) -> impl Future<Output = Result<(), Self::StateStoreError>> + Send;
}

#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct SignalPassword(String);

impl SignalPassword {
    pub fn generate<R: Rng + CryptoRng>(csprng: &mut R) -> Self {
        Self(Alphanumeric.sample_string(csprng, 24))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SignalPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignalPassword([REDACTED])")
    }
}

impl<'de> Deserialize<'de> for SignalPassword {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let password = String::deserialize(deserializer)?;
        (!password.is_empty())
            .then_some(Self(password))
            .ok_or_else(|| serde::de::Error::custom("empty signal password"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct RegistrationId(u32);

impl RegistrationId {
    pub const MAX: u32 = 0x3FFF;

    pub fn generate<R: Rng + CryptoRng>(csprng: &mut R) -> Self {
        Self(csprng.random_range(1..=Self::MAX))
    }
}

impl TryFrom<u32> for RegistrationId {
    type Error = &'static str;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        (1..=Self::MAX)
            .contains(&value)
            .then_some(Self(value))
            .ok_or("registration ID outside 1..=0x3FFF")
    }
}

impl From<RegistrationId> for u32 {
    fn from(id: RegistrationId) -> u32 {
        id.0
    }
}

#[derive(Default, Serialize, Deserialize)]
struct RawAccountKind {
    #[serde(default)]
    phone_number: Option<PhoneNumber>,
    #[serde(default)]
    pni: Option<Uuid>,
    #[serde(default)]
    pni_registration_id: Option<RegistrationId>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(try_from = "RawAccountKind", into = "RawAccountKind")]
pub enum AccountKind {
    Classic {
        phone_number: PhoneNumber,
        pni: Uuid,
        pni_registration_id: Option<RegistrationId>,
    },
    Numberless,
}

impl TryFrom<RawAccountKind> for AccountKind {
    type Error = &'static str;

    fn try_from(raw: RawAccountKind) -> Result<Self, Self::Error> {
        let pni = raw.pni.unwrap_or_default();
        match raw.phone_number {
            Some(phone_number) => Ok(Self::Classic {
                phone_number,
                pni,
                pni_registration_id: raw.pni_registration_id,
            }),
            None if !pni.is_nil() || raw.pni_registration_id.is_some() => {
                Err("PNI data on numberless registration")
            }
            None => Ok(Self::Numberless),
        }
    }
}

impl From<AccountKind> for RawAccountKind {
    fn from(kind: AccountKind) -> Self {
        match kind {
            AccountKind::Classic {
                phone_number,
                pni,
                pni_registration_id,
            } => Self {
                phone_number: Some(phone_number),
                pni: Some(pni),
                pni_registration_id,
            },
            AccountKind::Numberless => Self::default(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SignalRegistration {
    pub signal_servers: SignalServers,
    pub device_name: Option<String>,
    #[serde(rename = "uuid", deserialize_with = "deserialize_non_nil_uuid")]
    pub aci: Uuid,
    #[serde(flatten)]
    pub kind: AccountKind,
    pub password: SignalPassword,
    #[serde(
        default = "default_device_id",
        serialize_with = "serde_device_id::serialize",
        deserialize_with = "deserialize_device_id"
    )]
    pub device_id: DeviceId,
    pub registration_id: RegistrationId,
    #[serde(
        serialize_with = "serialize_profile_key",
        deserialize_with = "deserialize_profile_key"
    )]
    pub profile_key: ProfileKey,
}

impl SignalRegistration {
    pub fn presage_registration(&self) -> Result<Option<RegistrationData>, serde_json::Error> {
        matches!(self.kind, AccountKind::Classic { .. })
            .then(|| serde_json::from_slice(&serde_json::to_vec(self)?))
            .transpose()
    }

    pub fn pni(&self) -> Uuid {
        match &self.kind {
            AccountKind::Classic { pni, .. } => *pni,
            AccountKind::Numberless => Uuid::nil(),
        }
    }

    pub fn pni_registration_id(&self) -> Result<u32, SignalProtocolError> {
        match &self.kind {
            AccountKind::Classic {
                pni_registration_id: Some(id),
                ..
            } => Ok(u32::from(*id)),
            _ => Err(SignalProtocolError::InvalidState(
                "failed to load PNI registration ID",
                "no PNI registration ID".into(),
            )),
        }
    }

    pub fn login(&self) -> String {
        if self.device_id == *DEFAULT_DEVICE_ID {
            self.aci.to_string()
        } else {
            format!("{}.{}", self.aci, self.device_id)
        }
    }

    pub fn basic_auth_header(&self) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", self.login(), self.password.as_str()))
        )
    }
}

fn default_device_id() -> DeviceId {
    *DEFAULT_DEVICE_ID
}

fn deserialize_non_nil_uuid<'de, D: Deserializer<'de>>(d: D) -> Result<Uuid, D::Error> {
    let uuid = Uuid::deserialize(d)?;
    (!uuid.is_nil())
        .then_some(uuid)
        .ok_or_else(|| serde::de::Error::custom("nil ACI UUID"))
}

fn deserialize_device_id<'de, D: Deserializer<'de>>(d: D) -> Result<DeviceId, D::Error> {
    match Option::<u32>::deserialize(d)? {
        None => Ok(*DEFAULT_DEVICE_ID),
        Some(id) => DeviceId::try_from(id)
            .map_err(|_| serde::de::Error::custom("device ID outside valid range")),
    }
}

fn serialize_profile_key<S: Serializer>(key: &ProfileKey, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(key.bytes))
}

fn deserialize_profile_key<'de, D: Deserializer<'de>>(d: D) -> Result<ProfileKey, D::Error> {
    let encoded = Cow::<'de, str>::deserialize(d)?;
    let bytes: [u8; 32] = STANDARD
        .decode(encoded.as_ref())
        .map_err(serde::de::Error::custom)?
        .try_into()
        .map_err(|b: Vec<u8>| serde::de::Error::invalid_length(b.len(), &"32"))?;
    Ok(ProfileKey::create(bytes))
}

#[cfg(test)]
pub(crate) fn test_registration(phone_number: Option<PhoneNumber>) -> SignalRegistration {
    let mut rng = rand::rng();
    let kind = match phone_number {
        Some(phone_number) => AccountKind::Classic {
            phone_number,
            pni: Uuid::new_v4(),
            pni_registration_id: Some(RegistrationId::generate(&mut rng)),
        },
        None => AccountKind::Numberless,
    };
    SignalRegistration {
        signal_servers: SignalServers::Production,
        device_name: Some("tranquil-pds".into()),
        aci: Uuid::new_v4(),
        kind,
        password: SignalPassword::generate(&mut rng),
        device_id: DeviceId::new(2).unwrap(),
        registration_id: RegistrationId::generate(&mut rng),
        profile_key: ProfileKey::create([1; 32]),
    }
}

#[cfg(test)]
pub(crate) async fn assert_store_registration_lifecycle<S: RegistrationStateStore>(store: &mut S) {
    use presage::libsignal_service::prelude::phonenumber;
    use presage::libsignal_service::protocol::{
        IdentityKeyPair, IdentityKeyStore, KeyPair, PreKeyId, PreKeyRecord, PreKeyStore, ServiceId,
    };

    assert!(store.load_registration_data().await.unwrap().is_none());
    assert!(!store.is_registered().await);
    assert!(store.sender_certificate().await.unwrap().is_none());

    let mut aci_store = store.aci_protocol_store();
    let pni_store = store.pni_protocol_store();

    let classic = test_registration(Some(phonenumber::parse(None, "+15550100").unwrap()));
    store.save_registration(&classic).await.unwrap();

    let loaded = store.load_registration().await.unwrap().expect("classic");
    assert_eq!(loaded.aci, classic.aci);
    assert!(matches!(loaded.kind, AccountKind::Classic { .. }));
    assert_ne!(loaded.pni(), Uuid::nil());
    assert_eq!(
        pni_store.get_local_registration_id().await.unwrap(),
        classic.pni_registration_id().unwrap()
    );

    let legacy = loaded.presage_registration().unwrap().expect("presage");
    store.save_registration_data(&legacy).await.unwrap();
    assert_eq!(
        store.load_registration().await.unwrap().unwrap().aci,
        classic.aci
    );

    let numberless = test_registration(None);
    store.save_registration(&numberless).await.unwrap();

    let loaded = store.load_registration().await.unwrap().unwrap();
    assert_eq!(loaded.aci, numberless.aci);
    assert!(matches!(loaded.kind, AccountKind::Numberless));
    assert!(loaded.presage_registration().unwrap().is_none());
    assert_eq!(loaded.pni(), Uuid::nil());
    assert_eq!(
        aci_store.get_local_registration_id().await.unwrap(),
        u32::from(numberless.registration_id)
    );
    assert!(pni_store.get_local_registration_id().await.is_err());

    let prekey_id = PreKeyId::from(1u32);
    let prekey = PreKeyRecord::new(prekey_id, &KeyPair::generate(&mut rand::rng()));
    aci_store.save_pre_key(prekey_id, &prekey).await.unwrap();
    store
        .set_pni_identity_key_pair(IdentityKeyPair::generate(&mut rand::rng()))
        .await
        .unwrap();
    store.clear_registration().await.unwrap();
    assert!(store.load_registration().await.unwrap().is_none());
    assert!(!store.is_registered().await);
    assert!(pni_store.get_identity_key_pair().await.is_err());
    assert!(aci_store.get_pre_key(prekey_id).await.is_err());

    let profile_uuid = Uuid::new_v4();
    let profile_service_id: ServiceId =
        presage::libsignal_service::protocol::Aci::from(profile_uuid).into();
    store
        .set_aci_identity_key_pair(IdentityKeyPair::generate(&mut rand::rng()))
        .await
        .unwrap();
    store.save_registration(&numberless).await.unwrap();
    store
        .upsert_profile_key(&profile_uuid, ProfileKey { bytes: [7u8; 32] })
        .await
        .unwrap();
    store.clear().await.unwrap();
    assert!(store.load_registration().await.unwrap().is_none());
    assert!(aci_store.get_identity_key_pair().await.is_err());
    assert!(
        store
            .profile_key(&profile_service_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secondary_device_login_should_append_device_id() {
        let mut reg = test_registration(None);
        reg.device_id = *DEFAULT_DEVICE_ID;
        assert_eq!(reg.login(), reg.aci.to_string());
        reg.device_id = DeviceId::new(3).unwrap();
        assert_eq!(reg.login(), format!("{}.3", reg.aci));
    }

    #[test]
    fn bad_registration_fields_must_fail_to_deserialize() {
        use serde_json::json;

        let base = serde_json::to_value(test_registration(None)).unwrap();
        [
            ("device_id", json!(300)),
            ("device_id", json!(0)),
            ("pni", json!(Uuid::new_v4())),
            ("pni_registration_id", json!(1)),
            ("password", json!("")),
            ("registration_id", json!(0)),
            ("registration_id", json!(RegistrationId::MAX + 1)),
            ("uuid", json!(Uuid::nil())),
        ]
        .into_iter()
        .for_each(|(field, val)| {
            let mut mutated = base.clone();
            mutated[field] = val;
            assert!(serde_json::from_value::<SignalRegistration>(mutated).is_err());
        });

        let mut sparse = base;
        let obj = sparse.as_object_mut().unwrap();
        obj.remove("pni");
        obj.remove("phone_number");
        obj.insert("device_id".into(), serde_json::Value::Null);
        let loaded: SignalRegistration = serde_json::from_value(sparse).unwrap();
        assert!(matches!(loaded.kind, AccountKind::Numberless));
        assert_eq!(loaded.device_id, *DEFAULT_DEVICE_ID);
    }
}
