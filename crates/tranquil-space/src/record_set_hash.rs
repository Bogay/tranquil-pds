use cid::Cid;
use tranquil_types::{Nsid, Rkey};

use crate::lthash::{Lthash, STATE_SIZE};

#[derive(Debug, Clone, thiserror::Error)]
pub enum RecordSetHashError {
    #[error("record set hash state must be {STATE_SIZE} bytes, got {0}")]
    InvalidStateLength(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetHashElement(String);

impl SetHashElement {
    pub fn new(collection: &Nsid, rkey: &Rkey, cid: &Cid) -> Self {
        Self(format!("{collection}/{rkey}/{cid}"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSetHash(Lthash);

impl RecordSetHash {
    pub fn empty() -> Self {
        Self(Lthash::empty())
    }

    pub fn from_state(state: &[u8]) -> Result<Self, RecordSetHashError> {
        let state = state
            .try_into()
            .map_err(|_| RecordSetHashError::InvalidStateLength(state.len()))?;
        Ok(Self(Lthash::from_state(state)))
    }

    pub fn add(&mut self, element: &SetHashElement) {
        self.0.add(element.0.as_bytes());
    }

    pub fn remove(&mut self, element: &SetHashElement) {
        self.0.remove(element.0.as_bytes());
    }

    pub fn state(&self) -> [u8; STATE_SIZE] {
        self.0.state()
    }

    pub fn digest(&self) -> [u8; 32] {
        self.0.digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("test_fixtures/lthash-vectors.json");

    fn element(record: &Value) -> SetHashElement {
        SetHashElement::new(
            &Nsid::new(record["collection"].as_str().unwrap()).unwrap(),
            &Rkey::new(record["rkey"].as_str().unwrap()).unwrap(),
            &record["cid"].as_str().unwrap().parse().unwrap(),
        )
    }

    #[test]
    fn matches_record_vectors() {
        let vectors: Value = serde_json::from_str(VECTORS).unwrap();
        let records = vectors["records"].as_array().unwrap();
        let record_vectors = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|v| v["name"].as_str().unwrap().starts_with("records_"));
        for vector in record_vectors {
            let mut hash = RecordSetHash::empty();
            for op in vector["ops"].as_array().unwrap() {
                let record = records
                    .iter()
                    .find(|r| r["element"] == op["element"])
                    .unwrap();
                match op["op"].as_str().unwrap() {
                    "add" => hash.add(&element(record)),
                    "remove" => hash.remove(&element(record)),
                    other => panic!("unknown op {other}"),
                }
            }
            assert_eq!(
                hex::encode(hash.digest()),
                vector["digest"],
                "{}",
                vector["name"]
            );
            assert_eq!(RecordSetHash::from_state(&hash.state()).unwrap(), hash);
        }
    }

    #[test]
    fn rejects_wrong_length_state() {
        assert!(matches!(
            RecordSetHash::from_state(&[0; 32]),
            Err(RecordSetHashError::InvalidStateLength(32))
        ));
    }
}
