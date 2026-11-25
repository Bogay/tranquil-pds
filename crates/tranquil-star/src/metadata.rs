use std::collections::BTreeMap;

use ipld_core::cid::{Cid, Version};
use ipld_core::ipld::Ipld;

const TYPE_KEY: &str = "$type";
const RAW_CODEC: u64 = 0x55;
const DRISL_CODEC: u64 = 0x71;
const SHA2_256: u64 = 0x12;
const DIGEST_SIZE: u8 = 32;

#[derive(Debug, thiserror::Error)]
pub enum MetadataError {
    #[error("metadata fields must not contain a {TYPE_KEY} key")]
    ReservedKey,
    #[error("failed to encode metadata: {0}")]
    Encode(String),
    #[error("failed to decode metadata: {0}")]
    Decode(String),
    #[error("metadata is not a map")]
    NotAMap,
    #[error("metadata has no {TYPE_KEY} text")]
    MissingType,
    #[error("metadata is not in canonical form")]
    NotCanonical,
    #[error("metadata contains a float that DRISL does not allow")]
    InvalidFloat,
    #[error("metadata contains a link that is not a DASL CID")]
    InvalidLink,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Metadata {
    type_name: String,
    fields: BTreeMap<String, Ipld>,
}

impl Metadata {
    pub fn new(
        type_name: impl Into<String>,
        fields: BTreeMap<String, Ipld>,
    ) -> Result<Self, MetadataError> {
        if fields.contains_key(TYPE_KEY) {
            return Err(MetadataError::ReservedKey);
        }
        fields.values().try_for_each(validate)?;
        Ok(Self {
            type_name: type_name.into(),
            fields,
        })
    }

    pub fn type_name(&self) -> &str {
        &self.type_name
    }

    pub fn fields(&self) -> &BTreeMap<String, Ipld> {
        &self.fields
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>, MetadataError> {
        let mut map = self.fields.clone();
        map.insert(TYPE_KEY.to_owned(), Ipld::String(self.type_name.clone()));
        serde_ipld_dagcbor::to_vec(&Ipld::Map(map))
            .map_err(|e| MetadataError::Encode(e.to_string()))
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, MetadataError> {
        let decoded = serde_ipld_dagcbor::from_slice(bytes)
            .map_err(|e| MetadataError::Decode(e.to_string()))?;
        let Ipld::Map(mut fields) = decoded else {
            return Err(MetadataError::NotAMap);
        };
        let Some(Ipld::String(type_name)) = fields.remove(TYPE_KEY) else {
            return Err(MetadataError::MissingType);
        };
        fields.values().try_for_each(validate)?;
        let metadata = Self { type_name, fields };
        // The CBOR library that we use can decode metadata that is not
        // STAR compliant. The spec requires that we check, so this step
        // verifies that we can encode to the exact same bytes.
        if metadata.encode().ok().as_deref() != Some(bytes) {
            return Err(MetadataError::NotCanonical);
        }
        Ok(metadata)
    }
}

fn validate(value: &Ipld) -> Result<(), MetadataError> {
    match value {
        Ipld::Float(float) if !float.is_finite() || is_negative_zero(*float) => {
            Err(MetadataError::InvalidFloat)
        }
        Ipld::Link(cid) if !is_dasl_cid(cid) => Err(MetadataError::InvalidLink),
        Ipld::List(items) => items.iter().try_for_each(validate),
        Ipld::Map(map) => map.values().try_for_each(validate),
        _ => Ok(()),
    }
}

fn is_negative_zero(float: f64) -> bool {
    float == 0.0 && float.is_sign_negative()
}

fn is_dasl_cid(cid: &Cid) -> bool {
    cid.version() == Version::V1
        && matches!(cid.codec(), RAW_CODEC | DRISL_CODEC)
        && cid.hash().code() == SHA2_256
        && cid.hash().size() == DIGEST_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures;

    #[test]
    fn encodes_types_and_fields_as_one_map() {
        let fields = BTreeMap::from([("arr".to_owned(), Ipld::List(vec![]))]);
        let metadata = Metadata::new("abc", fields).unwrap();
        assert_eq!(
            hex::encode(metadata.encode().unwrap()),
            "a2636172728065247479706563616263"
        );
    }

    #[test]
    fn decodes_what_it_encodes() {
        let fields = BTreeMap::from([("arr".to_owned(), Ipld::List(vec![]))]);
        let metadata = Metadata::new("abc", fields).unwrap();
        let bytes = metadata.encode().unwrap();
        assert_eq!(Metadata::decode(&bytes).unwrap(), metadata);
    }

    #[test]
    fn rejects_invalid_metadata() {
        let decode = |input: &str| Metadata::decode(&hex::decode(input).unwrap());
        assert!(matches!(decode("01"), Err(MetadataError::NotAMap)));
        assert!(matches!(decode("a0"), Err(MetadataError::MissingType)));
        assert!(matches!(
            decode("a165247479706501"),
            Err(MetadataError::MissingType)
        ));
        assert!(matches!(
            decode("a2652474797065636162636361727280"),
            Err(MetadataError::NotCanonical)
        ));
    }

    #[test]
    fn rejects_values_drisl_forbids() {
        let new = |value| Metadata::new("abc", BTreeMap::from([("v".to_owned(), value)]));
        let sha1_cid = hex::decode("01551114f572d396fae9206628714fb2ce00f72e94f2258f").unwrap();
        let sha1_cid = Cid::try_from(sha1_cid).unwrap();
        assert!(matches!(
            new(Ipld::Float(-0.0)),
            Err(MetadataError::InvalidFloat)
        ));
        assert!(matches!(
            new(Ipld::List(vec![Ipld::Float(f64::NAN)])),
            Err(MetadataError::InvalidFloat)
        ));
        assert!(matches!(
            new(Ipld::Link(sha1_cid)),
            Err(MetadataError::InvalidLink)
        ));
    }

    #[test]
    fn follows_drisl_test_suite() {
        for test in fixtures::drisl() {
            let expected = match test["type"].as_str().unwrap() {
                "roundtrip" => true,
                "invalid_in" => false,
                _ => continue,
            };
            let mut bytes = hex::decode("a26176").unwrap();
            bytes.extend(fixtures::bytes(&test["data"]));
            bytes.extend(hex::decode("6524747970656174").unwrap());
            assert_eq!(
                Metadata::decode(&bytes).is_ok(),
                expected,
                "{}",
                test["name"]
            );
        }
    }

    #[test]
    fn rejects_type_key_in_fields() {
        let fields = BTreeMap::from([("$type".to_owned(), Ipld::Integer(1))]);
        assert!(matches!(
            Metadata::new("abc", fields),
            Err(MetadataError::ReservedKey)
        ));
    }
}
