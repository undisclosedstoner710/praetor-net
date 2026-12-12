#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The parser may reject any input, but it must not panic or allocate
    // without a bound.
    let _ = pnet_core::crypto::init_meta(data);
});
