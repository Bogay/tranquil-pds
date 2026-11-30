use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use crate::{Did, Nsid, Rkey};

pub const SPACE_URI_PREFIX: &str = "at:space/";

// Same cap as an AT URI.
const SPACE_URI_MAX_LEN: usize = 8192;

validated_string_newtype! {
    pub struct SpaceType;
    error = SpaceTypeError;
    label = "space type";
    validator = |s| jacquard_common::types::string::Nsid::new(s).map(|v| v.as_str().to_owned()).map_err(|_| ());
}

// An skey has the same syntax as a record key, but it names a space and not a record,
// so it gets its own type to keep the two from being swapped.
validated_string_newtype! {
    pub struct Skey;
    error = SkeyError;
    label = "space key";
    validator = |s| jacquard_common::types::string::Rkey::new(s).map(|v| v.as_str().to_owned()).map_err(|_| ());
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
                parse_space(space_did, space_type, skey).and_then(|space| {
                    Ok(Self {
                        space,
                        author: Did::new(*author).map_err(|_| SpaceUriErrorKind::AuthorDid)?,
                        collection: Nsid::new(*collection)
                            .map_err(|_| SpaceUriErrorKind::Collection)?,
                        rkey: Rkey::new(*rkey).map_err(|_| SpaceUriErrorKind::Rkey)?,
                    })
                })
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

fn path_segments(s: &str) -> Result<Vec<&str>, SpaceUriError> {
    let fail = |kind| Err(SpaceUriError::new(s, kind));

    if s.len() > SPACE_URI_MAX_LEN {
        return fail(SpaceUriErrorKind::TooLong);
    }

    let Some(path) = s.strip_prefix(SPACE_URI_PREFIX) else {
        return fail(SpaceUriErrorKind::NotASpaceUri);
    };

    // The reference PDS lets a `#` fragment through here, the spec doesn't.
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
        f.write_str(match self {
            Self::TooLong => "longer than 8192 bytes",
            Self::NotASpaceUri => "does not start with \"at:space/\"",
            Self::QueryOrFragment => "has a query or a fragment",
            Self::SegmentCount => "wrong number of path segments",
            Self::SpaceDid => "space must be a DID",
            Self::SpaceType => "space type must be an NSID",
            Self::Skey => "invalid space key",
            Self::AuthorDid => "author must be a DID",
            Self::Collection => "collection must be an NSID",
            Self::Rkey => "invalid record key",
        })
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

    // Test cases ported from bluesky-social/atproto packages/syntax
    // (tests/aturi-string.test.ts and tests/aturi.test.ts) on permissioned-data-stacked.
    // We're strict only, and we refuse fragments, so upstream's loose cases and
    // `#/frag` case are expected to fail here.

    const SPACE: &str = "at:space/did:plc:asdf123/com.example.group/default";
    const RECORD: &str = "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123";

    fn kind_as_ref(uri: &str) -> SpaceUriErrorKind {
        SpaceRef::parse(uri)
            .err()
            .unwrap_or_else(|| panic!("{uri} parsed as a space ref"))
            .kind()
    }

    fn kind_as_record(uri: &str) -> SpaceUriErrorKind {
        SpaceRecordUri::parse(uri)
            .err()
            .unwrap_or_else(|| panic!("{uri} parsed as a space record URI"))
            .kind()
    }

    fn assert_rejected_everywhere(uri: &str) {
        kind_as_ref(uri);
        kind_as_record(uri);
    }

    #[test]
    fn reads_the_parts_of_a_space_ref() {
        let space = SpaceRef::parse(SPACE).unwrap();

        assert_eq!(space.space_did(), "did:plc:asdf123");
        assert_eq!(space.space_type(), "com.example.group");
        assert_eq!(space.skey(), "default");
    }

    #[test]
    fn reads_the_parts_of_a_record_uri() {
        let record = SpaceRecordUri::parse(RECORD).unwrap();

        assert_eq!(record.space().space_did(), "did:plc:asdf123");
        assert_eq!(record.space().space_type(), "com.example.group");
        assert_eq!(record.space().skey(), "default");
        assert_eq!(record.author(), "did:plc:user1");
        assert_eq!(record.collection(), "com.atproto.feed.post");
        assert_eq!(record.rkey(), "abc123");
    }

    #[test]
    fn round_trips_through_display() {
        assert_eq!(SpaceRef::parse(SPACE).unwrap().to_string(), SPACE);
        assert_eq!(SpaceRecordUri::parse(RECORD).unwrap().to_string(), RECORD);
    }

    #[test]
    fn finds_the_space_a_record_belongs_to() {
        let record = SpaceRecordUri::parse(RECORD).unwrap();

        assert_eq!(record.space(), &SpaceRef::parse(SPACE).unwrap());
        assert_eq!(record.space().to_string(), SPACE);
    }

    #[test]
    fn builds_the_uri_of_a_record_in_the_space() {
        let record = SpaceRef::parse(SPACE).unwrap().record_uri(
            Did::new("did:plc:user1").unwrap(),
            Nsid::new("com.atproto.feed.post").unwrap(),
            Rkey::new("abc123").unwrap(),
        );

        assert_eq!(record.to_string(), RECORD);
        assert_eq!(record, SpaceRecordUri::parse(RECORD).unwrap());
    }

    #[test]
    fn a_space_ref_is_not_a_record_uri_and_back() {
        assert_eq!(kind_as_ref(RECORD), SpaceUriErrorKind::SegmentCount);
        assert_eq!(kind_as_record(SPACE), SpaceUriErrorKind::SegmentCount);
    }

    #[test]
    fn rejects_a_public_at_uri() {
        let public = "at://did:plc:asdf123/com.atproto.feed.post/abc";

        assert_eq!(kind_as_ref(public), SpaceUriErrorKind::NotASpaceUri);
        assert_eq!(kind_as_record(public), SpaceUriErrorKind::NotASpaceUri);
    }

    #[test]
    fn a_space_uri_is_not_an_at_uri() {
        assert!(AtUri::new(SPACE).is_err());
        assert!(AtUri::new(RECORD).is_err());
    }

    #[test]
    fn the_space_path_segment_does_not_make_a_space_uri() {
        let uri = "at://did:plc:asdf123/space/com.example.group/default";

        assert_eq!(kind_as_ref(uri), SpaceUriErrorKind::NotASpaceUri);
        assert_eq!(kind_as_record(uri), SpaceUriErrorKind::NotASpaceUri);
    }

    #[test]
    fn rejects_uris_that_address_neither_a_space_nor_a_record() {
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
    fn rejects_invalid_space_parts() {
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
    fn requires_the_space_and_the_author_to_be_dids() {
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
    fn accepts_any_valid_did_as_the_space_did() {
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
    fn rejects_queries_and_fragments() {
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
    fn rejects_a_trailing_slash() {
        assert_rejected_everywhere(&format!("{SPACE}/"));
        assert_rejected_everywhere(&format!("{RECORD}/"));
    }

    #[test]
    fn rejects_an_overlong_uri() {
        let uri = format!("{SPACE}{}", "a".repeat(SPACE_URI_MAX_LEN));
        assert_eq!(kind_as_ref(&uri), SpaceUriErrorKind::TooLong);
    }

    #[test]
    fn the_prefix_is_case_sensitive() {
        assert_eq!(
            kind_as_ref("AT:SPACE/did:plc:asdf123/com.example.group/default"),
            SpaceUriErrorKind::NotASpaceUri
        );
    }

    #[test]
    fn space_type_and_skey_are_validated() {
        assert!(SpaceType::new("com.example.group").is_ok());
        assert!(SpaceType::new("short").is_err());
        assert!(Skey::new("default").is_ok());
        for invalid in ["", ".", "..", "%%%", "a/b"] {
            assert!(Skey::new(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn serde_goes_through_the_string_form() {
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
}
