#[cfg(test)]
mod fixtures;
mod metadata;
mod reader;
mod writer;

pub use metadata::{Metadata, MetadataError};
pub use reader::{Limits, Pair, ReadError, Reader};
pub use writer::{WriteError, Writer};

const MAGIC: [u8; 4] = [0x2a, 0x6c, 0x01, 0x00];
const CONTROL_PAIR: u8 = 0x01;
const CONTROL_END: u8 = 0x00;
