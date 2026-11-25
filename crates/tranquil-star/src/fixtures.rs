use std::collections::BTreeMap;

use ipld_core::ipld::Ipld;
use serde_json::Value;

use crate::Metadata;

const DRISL_TAGS: [&str; 3] = ["dag-cbor", "dasl-cid", "basic"];
const BIG_DASL_CASE: &str = "Big DASL CID";

pub(crate) fn valid() -> Vec<Value> {
    serde_json::from_str(include_str!("test_fixtures/valid-star-fixtures.json")).unwrap()
}

pub(crate) fn invalid() -> Vec<Value> {
    serde_json::from_str(include_str!("test_fixtures/invalid-star-fixtures.json")).unwrap()
}

pub(crate) fn drisl() -> Vec<Value> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/test_fixtures/drisl");
    std::fs::read_dir(dir)
        .unwrap()
        .flat_map(|entry| {
            let json = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            serde_json::from_str::<Vec<Value>>(&json).unwrap()
        })
        .filter(|test| {
            let tags = test["tags"].as_array().unwrap();
            tags.iter()
                .any(|tag| DRISL_TAGS.contains(&tag.as_str().unwrap()))
        })
        .filter(|test| test["name"] != BIG_DASL_CASE)
        .collect()
}

pub(crate) fn metadata(meta: &Value) -> Metadata {
    let mut fields: BTreeMap<String, Ipld> = serde_json::from_value(meta.clone()).unwrap();
    let Some(Ipld::String(type_name)) = fields.remove("$type") else {
        panic!("fixture metadata has no $type string");
    };
    Metadata::new(type_name, fields).unwrap()
}

pub(crate) fn bytes(hex: &Value) -> Vec<u8> {
    hex::decode(hex.as_str().unwrap()).unwrap()
}
