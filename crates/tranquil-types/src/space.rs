use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use crate::{Did, Nsid, Rkey};

pub const SPACE_URI_PREFIX: &str = "at:space/";

validated_string_newtype! {
    pub struct SpaceType;
    error = SpaceTypeError;
    label = "space type";
    validator = |s| Nsid::new(s).map(Nsid::into_inner).map_err(|_| ());
}

// Separate from Rkey despite sharing its syntax, so space keys and record keys can't be mixed up.
validated_string_newtype! {
    pub struct Skey;
    error = SkeyError;
    label = "space key";
    validator = |s| jacquard_common::types::string::Rkey::new(s).map(|v| v.as_str().to_owned()).map_err(|_| ());
}

// Infallible as long as SpaceType's validator goes through Nsid.
impl From<Nsid> for SpaceType {
    fn from(nsid: Nsid) -> Self {
        Self(nsid.into_inner())
    }
}

/// `at:space/{spaceDid}/{spaceType}/{skey}`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpaceRef {
    space_did: Did,
    space_type: SpaceType,
    skey: Skey,
}

/// `at:space/{spaceDid}/{spaceType}/{skey}/{authorDid}/{collection}/{rkey}`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpaceRecordUri {
    space: SpaceRef,
    author: Did,
    collection: Nsid,
    rkey: Rkey,
}

/// Either a space ref or a record URI within a space.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SpaceUri {
    Ref(SpaceRef),
    Record(SpaceRecordUri),
}

impl SpaceRef {
    pub fn new(space_did: Did, space_type: SpaceType, skey: Skey) -> Self {
        Self {
            space_did,
            space_type,
            skey,
        }
    }

    pub fn parse(s: &str) -> Result<Self, SpaceUriError> {
        let parsed = match path_segments(s)?.as_slice() {
            [space_did, space_type, skey] => parse_space(space_did, space_type, skey),
            _ => Err(SpaceUriErrorKind::SegmentCount),
        };

        parsed.map_err(|kind| SpaceUriError::new(s, kind))
    }

    pub fn space_did(&self) -> &Did {
        &self.space_did
    }

    pub fn space_type(&self) -> &SpaceType {
        &self.space_type
    }

    pub fn skey(&self) -> &Skey {
        &self.skey
    }

    pub fn record_uri(&self, author: Did, collection: Nsid, rkey: Rkey) -> SpaceRecordUri {
        SpaceRecordUri::new(self.clone(), author, collection, rkey)
    }
}

impl SpaceRecordUri {
    pub fn new(space: SpaceRef, author: Did, collection: Nsid, rkey: Rkey) -> Self {
        Self {
            space,
            author,
            collection,
            rkey,
        }
    }

    pub fn parse(s: &str) -> Result<Self, SpaceUriError> {
        let parsed = match path_segments(s)?.as_slice() {
            [space_did, space_type, skey, author, collection, rkey] => {
                parse_record(space_did, space_type, skey, author, collection, rkey)
            }
            _ => Err(SpaceUriErrorKind::SegmentCount),
        };

        parsed.map_err(|kind| SpaceUriError::new(s, kind))
    }

    pub fn space(&self) -> &SpaceRef {
        &self.space
    }

    pub fn author(&self) -> &Did {
        &self.author
    }

    pub fn collection(&self) -> &Nsid {
        &self.collection
    }

    pub fn rkey(&self) -> &Rkey {
        &self.rkey
    }
}

impl SpaceUri {
    pub fn parse(s: &str) -> Result<Self, SpaceUriError> {
        let parsed = match path_segments(s)?.as_slice() {
            [space_did, space_type, skey] => {
                parse_space(space_did, space_type, skey).map(Self::Ref)
            }
            [space_did, space_type, skey, author, collection, rkey] => {
                parse_record(space_did, space_type, skey, author, collection, rkey)
                    .map(Self::Record)
            }
            _ => Err(SpaceUriErrorKind::SegmentCount),
        };

        parsed.map_err(|kind| SpaceUriError::new(s, kind))
    }
}

// Bail out before splitting on oversized inputs; 8 KiB matches the AT-URI limit.
const SPACE_URI_MAX_LEN: usize = 8192;

fn path_segments(s: &str) -> Result<Vec<&str>, SpaceUriError> {
    let fail = |kind| Err(SpaceUriError::new(s, kind));

    if s.len() > SPACE_URI_MAX_LEN {
        return fail(SpaceUriErrorKind::TooLong);
    }

    let Some(path) = s.strip_prefix(SPACE_URI_PREFIX) else {
        return fail(SpaceUriErrorKind::NotASpaceUri);
    };

    // Standard AT URIs allow `#fragment`, but space URIs forbid both queries and fragments.
    if path.contains(['?', '#']) {
        return fail(SpaceUriErrorKind::QueryOrFragment);
    }

    Ok(path.split('/').collect())
}

fn parse_space(
    space_did: &str,
    space_type: &str,
    skey: &str,
) -> Result<SpaceRef, SpaceUriErrorKind> {
    Ok(SpaceRef {
        space_did: Did::new(space_did).map_err(|_| SpaceUriErrorKind::SpaceDid)?,
        space_type: SpaceType::new(space_type).map_err(|_| SpaceUriErrorKind::SpaceType)?,
        skey: Skey::new(skey).map_err(|_| SpaceUriErrorKind::Skey)?,
    })
}

fn parse_record(
    space_did: &str,
    space_type: &str,
    skey: &str,
    author: &str,
    collection: &str,
    rkey: &str,
) -> Result<SpaceRecordUri, SpaceUriErrorKind> {
    Ok(SpaceRecordUri {
        space: parse_space(space_did, space_type, skey)?,
        author: Did::new(author).map_err(|_| SpaceUriErrorKind::AuthorDid)?,
        collection: Nsid::new(collection).map_err(|_| SpaceUriErrorKind::Collection)?,
        rkey: Rkey::new(rkey).map_err(|_| SpaceUriErrorKind::Rkey)?,
    })
}

impl fmt::Display for SpaceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{SPACE_URI_PREFIX}{}/{}/{}",
            self.space_did, self.space_type, self.skey
        )
    }
}

impl fmt::Display for SpaceRecordUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{}/{}/{}",
            self.space, self.author, self.collection, self.rkey
        )
    }
}

impl fmt::Display for SpaceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ref(space) => space.fmt(f),
            Self::Record(record) => record.fmt(f),
        }
    }
}

impl FromStr for SpaceUri {
    type Err = SpaceUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl FromStr for SpaceRef {
    type Err = SpaceUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl FromStr for SpaceRecordUri {
    type Err = SpaceUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SpaceRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SpaceRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;

        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl Serialize for SpaceRecordUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SpaceRecordUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;

        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl Serialize for SpaceUri {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for SpaceUri {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;

        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceUriErrorKind {
    TooLong,
    NotASpaceUri,
    QueryOrFragment,
    SegmentCount,
    SpaceDid,
    SpaceType,
    Skey,
    AuthorDid,
    Collection,
    Rkey,
}

impl fmt::Display for SpaceUriErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "exceeds {SPACE_URI_MAX_LEN} bytes"),
            Self::NotASpaceUri => write!(f, "missing '{SPACE_URI_PREFIX}' prefix"),
            Self::QueryOrFragment => f.write_str("queries and fragments are not allowed"),
            Self::SegmentCount => f.write_str("wrong number of path segments"),
            Self::SpaceDid => f.write_str("invalid space DID"),
            Self::SpaceType => f.write_str("invalid space type"),
            Self::Skey => f.write_str("invalid space key"),
            Self::AuthorDid => f.write_str("invalid author DID"),
            Self::Collection => f.write_str("invalid collection NSID"),
            Self::Rkey => f.write_str("invalid record key"),
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid space URI {input:?}: {kind}")]
pub struct SpaceUriError {
    input: String,
    kind: SpaceUriErrorKind,
}

impl SpaceUriError {
    fn new(input: &str, kind: SpaceUriErrorKind) -> Self {
        Self {
            input: input.to_owned(),
            kind,
        }
    }

    pub fn input(&self) -> &str {
        &self.input
    }

    pub fn kind(&self) -> SpaceUriErrorKind {
        self.kind
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AtUri;

    const SPACE: &str = "at:space/did:plc:asdf123/com.example.group/default";
    const RECORD: &str = "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123";

    fn kind_as_ref(uri: &str) -> SpaceUriErrorKind {
        SpaceRef::parse(uri).unwrap_err().kind()
    }

    fn kind_as_record(uri: &str) -> SpaceUriErrorKind {
        SpaceRecordUri::parse(uri).unwrap_err().kind()
    }

    fn assert_rejected_everywhere(uri: &str) {
        kind_as_ref(uri);
        kind_as_record(uri);
    }

    #[test]
    fn parse_space_ref() {
        let space = SpaceRef::parse(SPACE).unwrap();

        assert_eq!(space.space_did(), "did:plc:asdf123");
        assert_eq!(space.space_type(), "com.example.group");
        assert_eq!(space.skey(), "default");
    }

    #[test]
    fn parse_record_uri() {
        let record = SpaceRecordUri::parse(RECORD).unwrap();

        assert_eq!(record.space().space_did(), "did:plc:asdf123");
        assert_eq!(record.space().space_type(), "com.example.group");
        assert_eq!(record.space().skey(), "default");
        assert_eq!(record.author(), "did:plc:user1");
        assert_eq!(record.collection(), "com.atproto.feed.post");
        assert_eq!(record.rkey(), "abc123");
    }

    #[test]
    fn display_roundtrip() {
        assert_eq!(SpaceRef::parse(SPACE).unwrap().to_string(), SPACE);
        assert_eq!(SpaceRecordUri::parse(RECORD).unwrap().to_string(), RECORD);
    }

    #[test]
    fn space_uri_picks_ref_or_record() {
        assert_eq!(
            SpaceUri::parse(SPACE).unwrap(),
            SpaceUri::Ref(SpaceRef::parse(SPACE).unwrap())
        );
        assert_eq!(
            SpaceUri::parse(RECORD).unwrap(),
            SpaceUri::Record(SpaceRecordUri::parse(RECORD).unwrap())
        );
        assert_eq!(SpaceUri::parse(SPACE).unwrap().to_string(), SPACE);
        assert_eq!(SpaceUri::parse(RECORD).unwrap().to_string(), RECORD);
    }

    #[test]
    fn space_uri_rejects_other_segment_counts() {
        for uri in [
            "at:space/did:plc:asdf123/com.example.group",
            "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1",
        ] {
            assert_eq!(
                SpaceUri::parse(uri).unwrap_err().kind(),
                SpaceUriErrorKind::SegmentCount,
                "{uri}"
            );
        }
    }

    #[test]
    fn record_space_accessor() {
        let record = SpaceRecordUri::parse(RECORD).unwrap();

        assert_eq!(record.space(), &SpaceRef::parse(SPACE).unwrap());
        assert_eq!(record.space().to_string(), SPACE);
    }

    #[test]
    fn build_record_uri() {
        let record = SpaceRef::parse(SPACE).unwrap().record_uri(
            Did::new("did:plc:user1").unwrap(),
            Nsid::new("com.atproto.feed.post").unwrap(),
            Rkey::new("abc123").unwrap(),
        );

        assert_eq!(record.to_string(), RECORD);
        assert_eq!(record, SpaceRecordUri::parse(RECORD).unwrap());
    }

    #[test]
    fn rejects_cross_parsing() {
        assert_eq!(kind_as_ref(RECORD), SpaceUriErrorKind::SegmentCount);
        assert_eq!(kind_as_record(SPACE), SpaceUriErrorKind::SegmentCount);
    }

    #[test]
    fn rejects_standard_at_uri() {
        let public = "at://did:plc:asdf123/com.atproto.feed.post/abc";

        assert_eq!(kind_as_ref(public), SpaceUriErrorKind::NotASpaceUri);
        assert_eq!(kind_as_record(public), SpaceUriErrorKind::NotASpaceUri);
    }

    #[test]
    fn space_uri_is_not_at_uri() {
        assert!(AtUri::new(SPACE).is_err());
        assert!(AtUri::new(RECORD).is_err());
    }

    #[test]
    fn rejects_at_uri_with_space_segment() {
        let uri = "at://did:plc:asdf123/space/com.example.group/default";

        assert_eq!(kind_as_ref(uri), SpaceUriErrorKind::NotASpaceUri);
        assert_eq!(kind_as_record(uri), SpaceUriErrorKind::NotASpaceUri);
    }

    #[test]
    fn rejects_wrong_segment_count() {
        for uri in [
            "at:space",
            "at:space/did:plc:asdf123",
            "at:space/did:plc:asdf123/com.example.group",
            &format!("{SPACE}/did:plc:user1"),
            &format!("{SPACE}/did:plc:user1/com.atproto.feed.post"),
            &format!("{RECORD}/extra"),
        ] {
            assert_rejected_everywhere(uri);
        }
    }

    #[test]
    fn rejects_invalid_segments() {
        for (uri, expected) in [
            (
                "at:space/did:plc:asdf123/short/default".to_owned(),
                SpaceUriErrorKind::SpaceType,
            ),
            (
                "at:space/did:plc:asdf123/com.example.group/..".to_owned(),
                SpaceUriErrorKind::Skey,
            ),
            (
                "at:space//did:plc:asdf123/com.example.group/default".to_owned(),
                SpaceUriErrorKind::SegmentCount,
            ),
        ] {
            assert_eq!(kind_as_ref(&uri), expected, "{uri}");
        }

        for (uri, expected) in [
            (
                format!("{SPACE}/did:plc:user1/short/abc123"),
                SpaceUriErrorKind::Collection,
            ),
            (
                format!("{SPACE}/did:plc:user1/com.atproto.feed.post/.."),
                SpaceUriErrorKind::Rkey,
            ),
            (
                format!("{SPACE}/did:plc:user1/com.atproto.feed.post/%%%"),
                SpaceUriErrorKind::Rkey,
            ),
        ] {
            assert_eq!(kind_as_record(&uri), expected, "{uri}");
        }
    }

    #[test]
    fn requires_dids_for_space_and_author() {
        assert_eq!(
            kind_as_ref("at:space/user.bsky.social/com.example.group/default"),
            SpaceUriErrorKind::SpaceDid
        );
        assert_eq!(
            kind_as_ref("at:space/did:plc/com.example.group/default"),
            SpaceUriErrorKind::SpaceDid
        );
        assert_eq!(
            kind_as_record(&format!(
                "{SPACE}/user.bsky.social/com.atproto.feed.post/abc123"
            )),
            SpaceUriErrorKind::AuthorDid
        );
    }

    #[test]
    fn accepts_did_web_as_space() {
        for space_did in [
            "did:web:example.com",
            "did:web:foo_bar.example.com",
            "did:web:localhost%3A1234",
        ] {
            let uri = format!("at:space/{space_did}/com.example.group/default");
            let space = SpaceRef::parse(&uri).unwrap();
            assert_eq!(space.space_did(), space_did);
            assert_eq!(space.to_string(), uri);
        }
    }

    #[test]
    fn rejects_query_and_fragment() {
        // Upstream's AtUri tests allow `#/frag`, which does not apply to space URIs.
        for uri in [
            format!("{SPACE}#/frag"),
            format!("{SPACE}#"),
            format!("{SPACE}?foo=bar"),
            format!("{RECORD}#/frag"),
            format!("{RECORD}?foo=bar"),
        ] {
            assert_eq!(
                kind_as_ref(&uri),
                SpaceUriErrorKind::QueryOrFragment,
                "{uri}"
            );
            assert_eq!(
                kind_as_record(&uri),
                SpaceUriErrorKind::QueryOrFragment,
                "{uri}"
            );
        }
    }

    #[test]
    fn rejects_trailing_slash() {
        assert_rejected_everywhere(&format!("{SPACE}/"));
        assert_rejected_everywhere(&format!("{RECORD}/"));
    }

    #[test]
    fn rejects_overlong_uri() {
        let uri = format!("{SPACE}{}", "a".repeat(SPACE_URI_MAX_LEN));
        assert_eq!(kind_as_ref(&uri), SpaceUriErrorKind::TooLong);
    }

    #[test]
    fn case_sensitive_prefix() {
        assert_eq!(
            kind_as_ref("AT:SPACE/did:plc:asdf123/com.example.group/default"),
            SpaceUriErrorKind::NotASpaceUri
        );
    }

    #[test]
    fn space_type_and_skey_validation() {
        assert!(SpaceType::new("com.example.group").is_ok());
        assert!(SpaceType::new("short").is_err());
        assert!(Skey::new("default").is_ok());
        for invalid in ["", ".", "..", "%%%", "a/b"] {
            assert!(Skey::new(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn space_type_from_nsid() {
        let nsid = Nsid::new("com.example.group").unwrap();
        let space = SpaceRef::new(
            Did::new("did:plc:asdf123").unwrap(),
            nsid.into(),
            Skey::new("default").unwrap(),
        );
        assert_eq!(space, SpaceRef::parse(SPACE).unwrap());
    }

    #[test]
    fn serde_roundtrip() {
        let space = SpaceRef::parse(SPACE).unwrap();
        let json = serde_json::to_string(&space).unwrap();
        assert_eq!(json, format!("\"{SPACE}\""));
        assert_eq!(serde_json::from_str::<SpaceRef>(&json).unwrap(), space);

        let record = SpaceRecordUri::parse(RECORD).unwrap();
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(json, format!("\"{RECORD}\""));
        assert_eq!(
            serde_json::from_str::<SpaceRecordUri>(&json).unwrap(),
            record
        );

        assert!(serde_json::from_str::<SpaceRef>(&format!("\"{RECORD}\"")).is_err());
        assert!(serde_json::from_str::<SpaceRecordUri>(&format!("\"{SPACE}#/frag\"")).is_err());
    }

    #[test]
    fn space_uri_serde_roundtrip() {
        [SPACE, RECORD].iter().for_each(|s| {
            let uri = SpaceUri::parse(s).unwrap();
            let json = serde_json::to_string(&uri).unwrap();

            assert_eq!(json, format!("\"{s}\""));
            assert_eq!(serde_json::from_str::<SpaceUri>(&json).unwrap(), uri);
        });

        assert!(matches!(
            serde_json::from_str::<SpaceUri>(&format!("\"{SPACE}\"")).unwrap(),
            SpaceUri::Ref(_)
        ));
        assert!(matches!(
            serde_json::from_str::<SpaceUri>(&format!("\"{RECORD}\"")).unwrap(),
            SpaceUri::Record(_)
        ));
        assert!(serde_json::from_str::<SpaceUri>(&format!("\"{SPACE}/extra\"")).is_err());
    }
}
