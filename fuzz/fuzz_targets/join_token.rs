#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pnet_core::join;

fn public_key() -> &'static [u8; join::JOIN_PK_LEN] {
    static KEY: OnceLock<[u8; join::JOIN_PK_LEN]> = OnceLock::new();
    KEY.get_or_init(|| join::generate_keypair().expect("keygen").1)
}

fuzz_target!(|data: &[u8]| {
    // A fixed verification key is enough: the parser and signature check must
    // reject arbitrary bytes without panicking.
    let _ = join::verify(data, public_key(), Some("fuzz"), 1_700_000_000);
    let text = String::from_utf8_lossy(data);
    let _ = join::decode(&text);
});
