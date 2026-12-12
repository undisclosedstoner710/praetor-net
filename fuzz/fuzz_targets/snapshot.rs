#![no_main]

use libfuzzer_sys::fuzz_target;
use pnet_core::proto::{decompress, DeltaSnapshot, Snapshot};

fuzz_target!(|data: &[u8]| {
    let _ = Snapshot::decode(data);
    let _ = DeltaSnapshot::decode(data);
    // The compressed form carries its own length and run bounds.
    let _ = decompress(data);
});
