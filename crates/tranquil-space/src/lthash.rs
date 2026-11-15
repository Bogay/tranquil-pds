use sha2::{Digest, Sha256};

const LANES: usize = 1024;
pub(crate) const STATE_SIZE: usize = 2048;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Lthash {
    lanes: [u16; LANES],
}

impl Lthash {
    pub fn empty() -> Self {
        Self { lanes: [0; LANES] }
    }

    pub fn from_state(state: &[u8; STATE_SIZE]) -> Self {
        Self {
            lanes: lanes_from_bytes(state),
        }
    }

    pub fn add(&mut self, element: &[u8]) {
        let expanded = expand(element);
        for (lane, value) in self.lanes.iter_mut().zip(expanded) {
            *lane = lane.wrapping_add(value);
        }
    }

    pub fn remove(&mut self, element: &[u8]) {
        let expanded = expand(element);
        for (lane, value) in self.lanes.iter_mut().zip(expanded) {
            *lane = lane.wrapping_sub(value);
        }
    }

    pub fn state(&self) -> [u8; STATE_SIZE] {
        let mut bytes = [0u8; STATE_SIZE];
        for (chunk, lane) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(self.lanes) {
            *chunk = lane.to_le_bytes();
        }
        bytes
    }

    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.state()).into()
    }
}

impl std::fmt::Debug for Lthash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lthash(")?;
        self.digest()
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

fn expand(element: &[u8]) -> [u16; LANES] {
    let mut bytes = [0u8; STATE_SIZE];
    blake3::Hasher::new()
        .update(element)
        .finalize_xof()
        .fill(&mut bytes);
    lanes_from_bytes(&bytes)
}

fn lanes_from_bytes(bytes: &[u8; STATE_SIZE]) -> [u16; LANES] {
    let mut lanes = [0u16; LANES];
    for (lane, chunk) in lanes.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *lane = u16::from_le_bytes(*chunk);
    }
    lanes
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const VECTORS: &str = include_str!("test_fixtures/lthash-vectors.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    fn apply(ops: &[Value]) -> Lthash {
        let mut hash = Lthash::empty();
        for op in ops {
            let element = op["element"].as_str().unwrap().as_bytes();
            match op["op"].as_str().unwrap() {
                "add" => hash.add(element),
                "remove" => hash.remove(element),
                other => panic!("unknown op {other}"),
            }
        }
        hash
    }

    fn vector<'a>(vectors: &'a Value, name: &str) -> &'a Value {
        vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap()
    }

    #[test]
    fn matches_vectors() {
        let vectors = vectors();
        for vector in vectors["vectors"].as_array().unwrap() {
            let name = vector["name"].as_str().unwrap();
            let hash = apply(vector["ops"].as_array().unwrap());
            let first_lanes: Vec<u16> =
                serde_json::from_value(vector["first_lanes"].clone()).unwrap();
            assert_eq!(hex::encode(hash.digest()), vector["digest"], "{name}");
            assert_eq!(hash.lanes[..8], first_lanes[..], "{name}");
            if let Some(state) = vector.get("state") {
                assert_eq!(hex::encode(hash.state()), *state, "{name}");
            }
        }
    }

    #[test]
    fn matches_large_set_in_either_order() {
        let vectors = vectors();
        let expected = &vectors["large"]["digest"];
        let mut ascending = Lthash::empty();
        let mut descending = Lthash::empty();
        (0..1000).for_each(|i| ascending.add(format!("com.example.record/{i}").as_bytes()));
        (0..1000)
            .rev()
            .for_each(|i| descending.add(format!("com.example.record/{i}").as_bytes()));
        assert_eq!(hex::encode(ascending.digest()), *expected);
        assert_eq!(hex::encode(descending.digest()), *expected);
    }

    #[test]
    fn resumes_from_persisted_state() {
        let vectors = vectors();
        let state = hex::decode(vector(&vectors, "single_one")["state"].as_str().unwrap()).unwrap();
        let mut hash = Lthash::from_state(state.as_slice().try_into().unwrap());
        hash.add(b"two");
        assert_eq!(
            hex::encode(hash.digest()),
            vector(&vectors, "reference_one_two")["digest"]
        );
    }
}
