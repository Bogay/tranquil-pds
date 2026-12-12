use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::collections::HashMap;
use std::fmt;
use tranquil_types::{Language, Nsid, Skey};

#[derive(Debug, Serialize, Deserialize)]
pub struct LexiconDoc {
    pub lexicon: u32,
    pub id: Nsid,
    #[serde(default, deserialize_with = "deserialize_defs")]
    pub defs: HashMap<String, LexDef>,
}

fn deserialize_defs<'de, D>(deserializer: D) -> Result<HashMap<String, LexDef>, D::Error>
where
    D: Deserializer<'de>,
{
    let defs = HashMap::<String, LexDef>::deserialize(deserializer)?;
    if defs
        .iter()
        .any(|(name, def)| name != "main" && matches!(def, LexDef::Space(_)))
    {
        return Err(de::Error::custom("space definitions must be in defs.main"));
    }
    Ok(defs)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum LexDef {
    #[serde(rename = "record")]
    Record(LexRecord),
    #[serde(rename = "object")]
    Object(LexObject),
    #[serde(rename = "token")]
    Token {},
    #[serde(rename = "string")]
    StringDef(LexStringDef),
    #[serde(rename = "query")]
    Query {},
    #[serde(rename = "procedure")]
    Procedure {},
    #[serde(rename = "subscription")]
    Subscription {},
    #[serde(rename = "params")]
    Params {},
    #[serde(rename = "permission")]
    Permission {},
    #[serde(rename = "permission-set")]
    PermissionSet {},
    #[serde(rename = "space")]
    Space(LexSpace),
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LexRecord {
    #[serde(default)]
    pub key: Option<String>,
    pub record: LexObject,
}

#[derive(Debug, PartialEq, Eq)]
pub enum LexSpaceKey {
    Any,
    Nsid,
    Tid,
    Literal(Skey),
}

impl Serialize for LexSpaceKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Any => serializer.serialize_str("any"),
            Self::Nsid => serializer.serialize_str("nsid"),
            Self::Tid => serializer.serialize_str("tid"),
            Self::Literal(skey) => serializer.serialize_str(&format!("literal:{skey}")),
        }
    }
}

impl<'de> Deserialize<'de> for LexSpaceKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct LexSpaceKeyVisitor;

        impl de::Visitor<'_> for LexSpaceKeyVisitor {
            type Value = LexSpaceKey;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(r#""any", "nsid", "tid", or "literal:<skey>""#)
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match value {
                    "any" => Ok(LexSpaceKey::Any),
                    "nsid" => Ok(LexSpaceKey::Nsid),
                    "tid" => Ok(LexSpaceKey::Tid),
                    value => match value.strip_prefix("literal:") {
                        Some(literal) => Skey::new(literal)
                            .map(LexSpaceKey::Literal)
                            .map_err(E::custom),
                        None => Err(E::unknown_variant(
                            value,
                            &["any", "nsid", "tid", "literal:<skey>"],
                        )),
                    },
                }
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.visit_str(&value)
            }
        }

        deserializer.deserialize_str(LexSpaceKeyVisitor)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LexSpace {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub key: LexSpaceKey,
    #[serde(
        default,
        deserialize_with = "deserialize_space_title",
        skip_serializing_if = "String::is_empty"
    )]
    pub title: String,
    #[serde(
        default,
        rename = "title:lang",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub title_lang: HashMap<Language, String>,
    pub collections: Vec<Nsid>,
}

fn deserialize_space_title<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let title = String::deserialize(deserializer)?;
    if title.is_empty() {
        return Err(de::Error::custom("space title cannot be empty string"));
    }
    if title.len() > 64 {
        return Err(de::Error::custom("space title must be at most 64 bytes"));
    }
    Ok(title)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LexObject {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub nullable: Vec<String>,
    #[serde(default)]
    pub properties: HashMap<String, LexProperty>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum LexProperty {
    #[serde(rename = "string")]
    String(LexString),
    #[serde(rename = "integer")]
    Integer(LexInteger),
    #[serde(rename = "boolean")]
    Boolean {},
    #[serde(rename = "bytes")]
    Bytes(LexBytes),
    #[serde(rename = "cid-link")]
    CidLink {},
    #[serde(rename = "blob")]
    Blob(LexBlob),
    #[serde(rename = "unknown")]
    Unknown {},
    #[serde(rename = "ref")]
    Ref(LexRef),
    #[serde(rename = "union")]
    Union(LexUnion),
    #[serde(rename = "array")]
    Array(LexArray),
    #[serde(rename = "object")]
    Object(LexObject),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexString {
    #[serde(default)]
    pub max_length: Option<u64>,
    #[serde(default)]
    pub min_length: Option<u64>,
    #[serde(default)]
    pub max_graphemes: Option<u64>,
    #[serde(default)]
    pub min_graphemes: Option<u64>,
    #[serde(default)]
    pub format: Option<StringFormat>,
    #[serde(default)]
    pub known_values: Option<Vec<String>>,
    #[serde(rename = "enum", default)]
    pub enum_values: Option<Vec<String>>,
    #[serde(rename = "const", default)]
    pub const_value: Option<String>,
    #[serde(default)]
    pub default: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LexInteger {
    #[serde(default)]
    pub minimum: Option<i64>,
    #[serde(default)]
    pub maximum: Option<i64>,
    #[serde(default)]
    pub default: Option<i64>,
    #[serde(rename = "enum", default)]
    pub enum_values: Option<Vec<i64>>,
    #[serde(rename = "const", default)]
    pub const_value: Option<i64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexBytes {
    #[serde(default)]
    pub max_length: Option<u64>,
    #[serde(default)]
    pub min_length: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexBlob {
    #[serde(default)]
    pub accept: Option<Vec<String>>,
    #[serde(default)]
    pub max_size: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexArray {
    pub items: Box<LexProperty>,
    #[serde(default)]
    pub min_length: Option<u64>,
    #[serde(default)]
    pub max_length: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LexUnion {
    #[serde(default)]
    pub refs: Vec<String>,
    #[serde(default)]
    pub closed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexRef {
    #[serde(rename = "ref")]
    pub reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StringFormat {
    #[serde(rename = "did")]
    Did,
    #[serde(rename = "handle")]
    Handle,
    #[serde(rename = "at-uri")]
    AtUri,
    #[serde(rename = "datetime")]
    Datetime,
    #[serde(rename = "uri")]
    Uri,
    #[serde(rename = "cid")]
    Cid,
    #[serde(rename = "language")]
    Language,
    #[serde(rename = "tid")]
    Tid,
    #[serde(rename = "record-key")]
    RecordKey,
    #[serde(rename = "at-identifier")]
    AtIdentifier,
    #[serde(rename = "nsid")]
    Nsid,
    #[serde(rename = "space-ref")]
    SpaceRef,
}

pub enum ParsedRef<'a> {
    Local(&'a str),
    Qualified { nsid: &'a str, fragment: &'a str },
    Bare(&'a str),
}

pub fn parse_ref(reference: &str) -> ParsedRef<'_> {
    match reference.strip_prefix('#') {
        Some(local) => ParsedRef::Local(local),
        None => {
            let stripped = reference.strip_prefix("lex:").unwrap_or(reference);
            match stripped.split_once('#') {
                Some((nsid, fragment)) => ParsedRef::Qualified { nsid, fragment },
                None => ParsedRef::Bare(stripped),
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LexStringDef {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn space_doc(def: serde_json::Value) -> Result<LexiconDoc, serde_json::Error> {
        serde_json::from_value(json!({
            "lexicon": 1,
            "id": "com.example.forum",
            "defs": {"main": def}
        }))
    }

    #[test]
    fn parse_space_def() {
        let doc = space_doc(json!({
            "type": "space",
            "key": "any",
            "title": "Forum",
            "collections": ["com.example.forum.post", "com.example.forum.reply"]
        }))
        .unwrap();

        let Some(LexDef::Space(space)) = doc.defs.get("main") else {
            panic!("expected a space def");
        };
        assert_eq!(space.key, LexSpaceKey::Any);
        assert_eq!(
            space
                .collections
                .iter()
                .map(Nsid::as_str)
                .collect::<Vec<_>>(),
            ["com.example.forum.post", "com.example.forum.reply"]
        );
    }

    #[test]
    fn space_def_must_be_in_main() {
        let error = serde_json::from_value::<LexiconDoc>(json!({
            "lexicon": 1,
            "id": "com.example.forum",
            "defs": {
                "other": {
                    "type": "space",
                    "key": "any",
                    "collections": ["com.example.forum.post"]
                }
            }
        }))
        .unwrap_err();

        assert!(
            error
                .to_string()
                .contains("space definitions must be in defs.main")
        );
    }

    #[test]
    fn space_title_is_limited_to_64_characters() {
        let title = "x".repeat(64);
        assert!(
            space_doc(json!({
                "type": "space",
                "key": "any",
                "title": title,
                "collections": ["com.example.forum.post"]
            }))
            .is_ok()
        );

        let title = "x".repeat(65);
        assert!(
            space_doc(json!({
                "type": "space",
                "key": "any",
                "title": title,
                "collections": ["com.example.forum.post"]
            }))
            .is_err()
        );
    }

    #[test]
    fn space_key_literal_requires_valid_skey() {
        let doc = space_doc(json!({
            "type": "space",
            "key": "literal:valid_skey",
            "collections": ["com.example.forum.post"]
        }))
        .unwrap();
        let Some(LexDef::Space(space)) = doc.defs.get("main") else {
            panic!("expected a space def");
        };
        assert_eq!(
            space.key,
            LexSpaceKey::Literal(Skey::new("valid_skey").unwrap())
        );

        assert!(
            space_doc(json!({
                "type": "space",
                "key": "literal:",
                "collections": ["com.example.forum.post"]
            }))
            .is_err()
        );
        assert!(
            space_doc(json!({
                "type": "space",
                "key": "literal:has/slash",
                "collections": ["com.example.forum.post"]
            }))
            .is_err()
        );
    }

    #[test]
    fn space_def_rejects_invalid_collection() {
        assert!(
            space_doc(json!({"type": "space", "key": "any", "collections": ["not-an-nsid"]}))
                .is_err()
        );
    }

    #[test]
    fn space_def_requires_collections() {
        assert!(space_doc(json!({"type": "space", "key": "any"})).is_err());
    }
}
