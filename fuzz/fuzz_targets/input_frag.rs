#![no_main]

use libfuzzer_sys::fuzz_target;
use pnet_core::proto::{decode_frag, Input, Reliable};

fuzz_target!(|data: &[u8]| {
    let _ = Input::decode(data);
    let _ = decode_frag(data);
    let _ = Reliable::decode(data);
});
