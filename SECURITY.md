# Security policy

## Scope

PRAETOR NET/1 is a private-preview networking stack. The current build includes
a hybrid post-quantum handshake, authenticated records, replay defence, session
binding and input validation.

It does **not** yet include client authentication, rekeying, stateless handshake
cookies or congestion control. It has not had an independent cryptographic
audit. Treat it as research-grade infrastructure until those items are closed.

## Reporting a vulnerability

Do not open a public issue for a security problem. Use the repository's private
security advisory feature on GitHub:

1. Open the **Security** tab.
2. Choose **Advisories**.
3. Create a private draft advisory with the details and a reproduction.

Include:

- affected version or commit
- a minimal reproduction
- impact and attack path
- any suggested fix

## Operational baseline

- Keep `server.key` private; ship only `server.pub`.
- Use a firewall; open only the UDP game port.
- Lower `--hs-per-ip` to 16–64 on a public address.
- Do not run as root.
- Use a DDoS scrubbing layer before a public launch.
- Rotate the server key by moving clients to a new shard.
- Do not rely on pnet for account identity or anti-cheat.
