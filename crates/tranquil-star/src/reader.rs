use std::io::{self, Read};

use crate::metadata::{Metadata, MetadataError};
use crate::{CONTROL_END, CONTROL_PAIR, MAGIC};
use tranquil_io::{VarintError, read_varint};

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("failed to read archive: {0}")]
    Io(#[from] io::Error),
    #[error("not a STAR archive")]
    InvalidMagic,
    #[error("length prefix is not in its shortest form")]
    LengthNotMinimal,
    #[error("length prefix is too long")]
    LengthTooLong,
    #[error(transparent)]
    Metadata(#[from] MetadataError),
    #[error("{what} is {len} bytes, over the limit of {limit}")]
    TooLarge {
        what: &'static str,
        len: u64,
        limit: u64,
    },
    #[error("invalid control byte {0:#04x}")]
    InvalidControlByte(u8),
    #[error("unexpected bytes after the end of the archive")]
    TrailingBytes,
}

impl From<VarintError> for ReadError {
    fn from(error: VarintError) -> Self {
        match error {
            VarintError::Io(error) => Self::Io(error),
            VarintError::NotMinimal => Self::LengthNotMinimal,
            VarintError::TooLong => Self::LengthTooLong,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Limits {
    pub metadata: Option<u64>,
    pub key: Option<u64>,
    pub value: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

pub struct Reader<R> {
    input: R,
    limits: Limits,
    metadata: Metadata,
    finished: bool,
}

impl<R: Read> Reader<R> {
    pub fn new(mut input: R, limits: Limits) -> Result<Self, ReadError> {
        let mut magic = [0u8; MAGIC.len()];
        input.read_exact(&mut magic)?;
        if magic != MAGIC {
            return Err(ReadError::InvalidMagic);
        }
        let metadata = read_frame(&mut input, "metadata", limits.metadata)?;
        Ok(Self {
            input,
            limits,
            metadata: Metadata::decode(&metadata)?,
            finished: false,
        })
    }

    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    fn read_pair(&mut self) -> Result<Option<Pair>, ReadError> {
        let mut control = [0u8];
        self.input.read_exact(&mut control)?;
        match control[0] {
            CONTROL_PAIR => Ok(Some(Pair {
                key: read_frame(&mut self.input, "key", self.limits.key)?,
                value: read_frame(&mut self.input, "value", self.limits.value)?,
            })),
            CONTROL_END => match self.input.read_exact(&mut control) {
                Ok(()) => Err(ReadError::TrailingBytes),
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
                Err(e) => Err(e.into()),
            },
            other => Err(ReadError::InvalidControlByte(other)),
        }
    }
}

impl<R: Read> Iterator for Reader<R> {
    type Item = Result<Pair, ReadError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let pair = self.read_pair();
        self.finished = !matches!(pair, Ok(Some(_)));
        pair.transpose()
    }
}

fn read_frame<R: Read>(
    mut input: R,
    what: &'static str,
    limit: Option<u64>,
) -> Result<Vec<u8>, ReadError> {
    let len = read_varint(&mut input)?;
    if let Some(limit) = limit
        && len > limit
    {
        return Err(ReadError::TooLarge { what, len, limit });
    }
    let mut bytes = Vec::new();
    input.take(len).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{self, bytes, metadata};

    fn read(star: &[u8], limits: Limits) -> Result<Vec<Pair>, ReadError> {
        Reader::new(star, limits)?.collect()
    }

    #[test]
    fn reads_valid_fixtures() {
        for fixture in fixtures::valid() {
            let decoded = &fixture["decoded"];
            let star = bytes(&fixture["star_hex"]);
            let reader = Reader::new(star.as_slice(), Limits::default()).unwrap();
            assert_eq!(
                reader.metadata(),
                &metadata(&decoded["meta"]),
                "{}",
                fixture["comment"]
            );
            let pairs: Vec<Pair> = reader.collect::<Result<_, _>>().unwrap();
            let expected: Vec<Pair> = decoded["pairs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| Pair {
                    key: bytes(&pair["key_hex"]),
                    value: bytes(&pair["value_hex"]),
                })
                .collect();
            assert_eq!(pairs, expected, "{}", fixture["comment"]);
        }
    }

    #[test]
    fn rejects_invalid_fixtures() {
        for fixture in fixtures::invalid() {
            let star = bytes(&fixture["star_hex"]);
            assert!(
                read(&star, Limits::default()).is_err(),
                "{}",
                fixture["comment"]
            );
        }
    }

    #[test]
    fn enforces_limits() {
        let star = hex::decode("2a6c010009a1652474797065616101026b6b0376767600").unwrap();
        let exact = Limits {
            metadata: Some(9),
            key: Some(2),
            value: Some(3),
        };
        assert!(read(&star, exact).is_ok());
        let too_large = |limits| match read(&star, limits) {
            Err(ReadError::TooLarge { what, .. }) => what,
            other => panic!("expected TooLarge, got {other:?}"),
        };
        let none = Limits::default();
        assert_eq!(
            too_large(Limits {
                metadata: Some(8),
                ..none
            }),
            "metadata"
        );
        assert_eq!(
            too_large(Limits {
                key: Some(1),
                ..none
            }),
            "key"
        );
        assert_eq!(
            too_large(Limits {
                value: Some(2),
                ..none
            }),
            "value"
        );
    }

    #[test]
    fn reports_truncated_input_as_io() {
        let truncated = [
            "2a6c010080",
            "2a6c010008a16524747970656001808080808080808040ff",
        ];
        for star in truncated {
            let result = read(&hex::decode(star).unwrap(), Limits::default());
            assert!(matches!(result, Err(ReadError::Io(_))), "{star}");
        }
    }
}
