# License

PRAETOR NET/1 (`praetor-net/`) is licensed under
**GPL-3.0-or-later** because `pnet-core` links the vendored `praetor` crate,
which uses that licence.

LeonidaMP's own server, launcher and adapter remain MIT OR Apache-2.0. Keep the
transport in a separate process unless the project owner accepts a combined
GPL binary. See `docs/LEONIDAMP.md`.

The upstream Praetor protocol is at
<https://github.com/nobody71004/praetor-protocol>. The vendored copy used by
this workspace is `../udp-praetor/vendor/praetor-rs`.
