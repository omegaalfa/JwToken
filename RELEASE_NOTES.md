# JwToken 2.0.0 Release Notes

## Overview

JwToken 2.0.0 is the PHP 8.6-only major release. It keeps the public
`Omegaalfa\\Jwtoken\\JwToken` facade while completing the internal architecture,
hardening validation and documenting the exact native cryptographic backends.

## Highlights

- Exact support for 16 JOSE configurations across HMAC, RSA, RSA-PSS, ECDSA,
  Ed25519, Ed448 and explicitly configured legacy EdDSA.
- Fixed-order validation pipeline with closed failure behavior.
- Strict canonical Base64URL and duplicate JSON-property detection.
- Rejection of unsupported critical headers and all token-supplied key sources.
- Per-instance SHA-256 public-key cache with bounded size, rotation detection and
  clone isolation.
- Internal namespaces for algorithm descriptors, cryptographic strategies, key
  management and validation.
- Native OpenSSL and Sodium backends only; no production crypto dependencies.
- Strict Claims Set hardening: configured maximum age requires `iat`, optional
  required expiration is available through `setRequireExpiration(true)`,
  malformed `aud` and present `jti` values are rejected, and token creation has
  no implicit error-log side effect.

## Breaking changes and migration

1. Upgrade the runtime to PHP `8.6` or newer.
2. Ensure `ext-openssl` is enabled. Install/enable `ext-sodium` when using
   `Ed25519` or `EdDSA` configured with `Ed25519`.
3. Replace public writes to `pathPrivateKey` or `pathPublicKey` with the
   constructor or `set*KeyPaths()` methods.
4. Do not import internal classes from their old root namespace. They now live
   under `Omegaalfa\\Jwtoken\\Algorithm`, `Crypto`, `Keys` and `Validation` and
   are marked `@internal`.
5. For legacy EdDSA, pass the trusted fifth constructor argument explicitly:

   ```php
   $jwt = new JwToken('', 'EdDSA', $private, $public, 'Ed25519');
   ```

   Prefer `Ed25519` or `Ed448` directly for new applications.
6. Review strict validation behavior for `kid`, `crit`, Base64URL, timestamps,
   claims and generic validation errors.

## Requirements and limitations

- PHP `^8.6` and `ext-openssl` are required.
- `ext-sodium` is optional at installation time but required for Ed25519.
- Ed448 requires an active OpenSSL 3 provider.
- ES256K depends on provider and crypto-policy support for secp256k1.
- ML-DSA is not supported.
- The library does not provide rate limiting, persistent revocation, key storage,
  authorization policy or continuous fuzzing.
- Internal `@internal` namespaces are not compatibility contracts.

## Verification

The release candidate was checked with 273 PHPUnit tests, 2,605 assertions,
90.85% line coverage, PHPStan, CS Fixer, Composer quality, Composer validation,
Composer audit and a complete benchmark of all 16 identifiers (including both
explicit EdDSA curve configurations). The security-fix benchmark comparison
against commit `331535f` measured mean median operation time of 528.468 µs
after versus 522.134 µs before (+1.21% aggregate; within normal benchmark
noise), with no functional regression. Local
verification used PHP 8.6.0, OpenSSL 3.5.5 and Sodium 1.0.18.

Mutation testing was intentionally not run during release preparation. See
`docs/SECURITY_BEST_PRACTICES.md` for residual risks and published security
guidance.
