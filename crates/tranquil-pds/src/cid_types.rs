use cid::Cid;
use std::fmt;
use std::str::FromStr;
use tranquil_types::CidLink;

#[derive(Debug, thiserror::Error)]
pub enum DagCborCidError {
    #[error("{0}")]
    Parse(#[from] cid::Error),
    #[error("CID must be CIDv1 dag-cbor sha-256")]
    UnsupportedFormat,
}

fn check_dag_cbor(cid: Cid) -> Result<Cid, DagCborCidError> {
    if cid.version() == cid::Version::V1
        && cid.codec() == 0x71
        && cid.hash().code() == 0x12
        && cid.hash().size() == 32
    {
        Ok(cid)
    } else {
        Err(DagCborCidError::UnsupportedFormat)
    }
}

macro_rules! dag_cbor_cid_newtype {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(Cid);

        impl $name {
            pub fn try_new(cid: Cid) -> Result<Self, DagCborCidError> {
                check_dag_cbor(cid).map(Self)
            }

            pub fn as_cid(&self) -> &Cid {
                &self.0
            }

            pub fn into_cid(self) -> Cid {
                self.0
            }

            pub fn to_bytes(&self) -> Vec<u8> {
                self.0.to_bytes()
            }

            pub fn to_cid_link(&self) -> CidLink {
                CidLink::from_cid(&self.0)
            }
        }

        impl From<$name> for Cid {
            fn from(cid: $name) -> Self {
                cid.0
            }
        }

        impl From<&$name> for CidLink {
            fn from(cid: &$name) -> Self {
                cid.to_cid_link()
            }
        }

        impl FromStr for $name {
            type Err = DagCborCidError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Cid::from_str(s)
                    .map_err(DagCborCidError::Parse)
                    .and_then(Self::try_new)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0)
            }
        }

        impl AsRef<Cid> for $name {
            fn as_ref(&self) -> &Cid {
                &self.0
            }
        }
    };
}

dag_cbor_cid_newtype!(CommitCid);
dag_cbor_cid_newtype!(MstRootCid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RecordCid(Cid);

impl RecordCid {
    pub fn new(cid: Cid) -> Self {
        Self(cid)
    }

    pub fn try_dag_cbor(cid: Cid) -> Result<Self, DagCborCidError> {
        check_dag_cbor(cid).map(Self)
    }

    pub fn as_cid(&self) -> &Cid {
        &self.0
    }

    pub fn into_cid(self) -> Cid {
        self.0
    }

    pub fn to_cid_link(&self) -> CidLink {
        CidLink::from_cid(&self.0)
    }
}

impl From<RecordCid> for Cid {
    fn from(record_cid: RecordCid) -> Self {
        record_cid.0
    }
}

impl FromStr for RecordCid {
    type Err = cid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Cid::from_str(s).map(Self)
    }
}

impl fmt::Display for RecordCid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<Cid> for RecordCid {
    fn as_ref(&self) -> &Cid {
        &self.0
    }
}
