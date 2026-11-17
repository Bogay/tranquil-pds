pub mod archival;
pub mod backup;
pub mod consistency;
pub mod eventlog;
#[cfg(any(test, feature = "test-harness"))]
pub mod gauntlet;
#[cfg(any(test, feature = "test-harness"))]
mod harness;
pub mod metastore;
mod record;

pub use tranquil_blockstore as blockstore;
pub use tranquil_io::clock;
use tranquil_io::io;
#[cfg(any(test, feature = "test-harness"))]
use tranquil_io::sim;

pub use blockstore::{BlocksSynced, PostBlockstoreHook};
#[cfg(any(test, feature = "test-harness"))]
pub use clock::SimClock;
pub use clock::{Clock, LogicalNanos, SystemClock};
#[cfg(any(test, feature = "test-harness"))]
pub use harness::{
    CrashTestResult, PristineComparisonResult, run_crash_test, run_pristine_comparison,
};
pub use io::{FileId, MappedFile, OpenOptions, RealIO, StorageIO};
pub use record::{
    FILE_MAGIC, FORMAT_VERSION, HEADER_SIZE, MAX_RECORD_PAYLOAD, RECORD_OVERHEAD, ReadRecord,
    RecordReader, RecordWriter,
};
#[cfg(any(test, feature = "test-harness"))]
pub use sim::{
    FaultConfig, LatencyNs, OpRecord, PristineGuard, Probability, SimulatedIO, SyncReorderWindow,
    sim_proptest_cases, sim_seed_count, sim_seed_range, sim_single_seed,
};
