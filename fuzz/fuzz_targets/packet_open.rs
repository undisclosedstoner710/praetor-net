#![no_main]

use libfuzzer_sys::fuzz_target;
use pnet_core::packet::{Header, RxKey};

fuzz_target!(|data: &[u8]| {
    // Parse the cleartext header first: this must reject short buffers.
    let _ = Header::decode(data);
    let mut rx = RxKey::new(&[7u8; 32], pnet_core::packet::DIR_C2S);
    let mut buf = data.to_vec();
    // Decryption, replay checks and epoch derivation must all fail closed.
    let _ = rx.open(&mut buf);
});
