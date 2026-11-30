use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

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

#[cfg(test)]
mod tests {
    use super::*;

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
