use std::io::{self, Write};

use crate::metadata::{Metadata, MetadataError};
use crate::{CONTROL_END, CONTROL_PAIR, MAGIC};
use tranquil_io::write_varint;

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error("failed to write archive: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Metadata(#[from] MetadataError),
}

pub struct Writer<W: Write> {
    out: Option<W>,
}

impl<W: Write> Writer<W> {
    pub fn new(mut out: W, metadata: &Metadata) -> Result<Self, WriteError> {
        let metadata = metadata.encode()?;
        out.write_all(&MAGIC)?;
        write_frame(&mut out, &metadata)?;
        Ok(Self { out: Some(out) })
    }

    pub fn write_pair(&mut self, key: &[u8], value: &[u8]) -> io::Result<()> {
        let out = self.out.as_mut().expect("output is held until finish");
        out.write_all(&[CONTROL_PAIR])?;
        write_frame(&mut *out, key)?;
        write_frame(out, value)
    }

    pub fn finish(mut self) -> io::Result<W> {
        let mut out = self.out.take().expect("output is held until finish");
        write_end(&mut out)?;
        Ok(out)
    }
}

impl<W: Write> Drop for Writer<W> {
    fn drop(&mut self) {
        if let Some(mut out) = self.out.take() {
            let _ = write_end(&mut out);
        }
    }
}

fn write_end<W: Write>(mut out: W) -> io::Result<()> {
    out.write_all(&[CONTROL_END])?;
    out.flush()
}

fn write_frame<W: Write>(mut out: W, bytes: &[u8]) -> io::Result<()> {
    write_varint(&mut out, bytes.len() as u64)?;
    out.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{self, bytes, metadata};

    #[test]
    fn writes_valid_fixtures() {
        for fixture in fixtures::valid() {
            let decoded = &fixture["decoded"];
            let mut writer = Writer::new(Vec::new(), &metadata(&decoded["meta"])).unwrap();
            for pair in decoded["pairs"].as_array().unwrap() {
                writer
                    .write_pair(&bytes(&pair["key_hex"]), &bytes(&pair["value_hex"]))
                    .unwrap();
            }
            assert_eq!(
                writer.finish().unwrap(),
                bytes(&fixture["star_hex"]),
                "{}",
                fixture["comment"]
            );
        }
    }

    #[test]
    fn finishes_the_archive_when_dropped() {
        let fixture = &fixtures::valid()[0];
        let mut out = Vec::new();
        drop(Writer::new(&mut out, &metadata(&fixture["decoded"]["meta"])).unwrap());
        assert_eq!(out, bytes(&fixture["star_hex"]));
    }
}
