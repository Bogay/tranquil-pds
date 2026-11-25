pub mod clock;
pub mod io;
#[cfg(any(test, feature = "test-harness"))]
pub mod sim;
pub mod varint;

#[cfg(any(test, feature = "test-harness"))]
pub use clock::SimClock;
pub use clock::{Clock, LogicalNanos, SystemClock, TimestampMicros, WallClockMs};
pub use io::{FileId, MappedFile, OpenOptions, RealIO, StorageIO};
#[cfg(any(test, feature = "test-harness"))]
pub use sim::{
    FaultConfig, LatencyNs, OpRecord, PristineGuard, Probability, SimulatedIO, SyncReorderWindow,
    sim_proptest_cases, sim_seed_count, sim_seed_range, sim_single_seed,
};
pub use varint::{VarintError, read_varint, write_varint};
