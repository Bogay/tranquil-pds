use std::io::{self, Read, Write};

const MAX_LEN: usize = 9;

#[derive(Debug, thiserror::Error)]
pub enum VarintError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("varint is not in its shortest form")]
    NotMinimal,
    #[error("varint is longer than {MAX_LEN} bytes")]
    TooLong,
}

pub fn write_varint<W: Write>(mut writer: W, mut value: u64) -> io::Result<()> {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            return writer.write_all(&[byte]);
        }
        writer.write_all(&[byte | 0x80])?;
    }
}

pub fn read_varint<R: Read>(mut reader: R) -> Result<u64, VarintError> {
    let mut value = 0u64;
    for index in 0..MAX_LEN {
        let mut byte = [0u8];
        reader.read_exact(&mut byte)?;
        let [byte] = byte;
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 != 0 {
            continue;
        }
        if byte == 0 && index > 0 {
            return Err(VarintError::NotMinimal);
        }
        return Ok(value);
    }
    Err(VarintError::TooLong)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: [(u64, &[u8]); 6] = [
        (0, &[0x00]),
        (127, &[0x7f]),
        (128, &[0x80, 0x01]),
        (300, &[0xac, 0x02]),
        (16384, &[0x80, 0x80, 0x01]),
        (
            u64::MAX >> 1,
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        ),
    ];

    #[test]
    fn write_shortest_form() {
        for (value, expected) in CASES {
            let mut out = Vec::new();
            write_varint(&mut out, value).unwrap();
            assert_eq!(out, expected, "{value}");
        }
    }

    #[test]
    fn reads_shortest_form() {
        for (expected, bytes) in CASES {
            assert_eq!(read_varint(bytes).unwrap(), expected);
        }
    }

    #[test]
    fn rejects_invalid_varints() {
        assert!(matches!(
            read_varint(&[0x80, 0x00][..]),
            Err(VarintError::NotMinimal)
        ));
        assert!(matches!(
            read_varint(&[0xff; 10][..]),
            Err(VarintError::TooLong)
        ));
        assert!(matches!(read_varint(&[0x80][..]), Err(VarintError::Io(_))));
    }
}
