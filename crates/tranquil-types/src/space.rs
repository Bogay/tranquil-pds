use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use crate::Did;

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

impl FromStr for SpaceRef {
    type Err = SpaceUriError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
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

    const SPACE: &str = "at:space/did:plc:asdf123/com.example.group/default";

    fn kind_as_ref(uri: &str) -> SpaceUriErrorKind {
        SpaceRef::parse(uri)
            .err()
            .unwrap_or_else(|| panic!("{uri} parsed as a space ref"))
            .kind()
    }

    #[test]
    fn reads_the_parts_of_a_space_ref() {
        let space = SpaceRef::parse(SPACE).unwrap();

        assert_eq!(space.space_did(), "did:plc:asdf123");
        assert_eq!(space.space_type(), "com.example.group");
        assert_eq!(space.skey(), "default");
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
}
