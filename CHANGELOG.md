# Changelog

All notable changes to JwToken are documented here. Dates use ISO 8601 format.

## [2.0.0] - 2026-12-05

### Breaking changes

- PHP `^8.6` is now required.
- `pathPrivateKey` and `pathPublicKey` are publicly readable but use asymmetric
  visibility and are no longer publicly writable. Use the constructor and
  `set*KeyPaths()` methods for configuration and rotation.
- Internal implementation classes moved to the `Algorithm`, `Crypto`, `Keys`
  and `Validation` namespaces and are marked `@internal`. They are not public
  extension points.
- Legacy `EdDSA` requires an explicit trusted `Ed25519` or `Ed448` fifth
  constructor argument. New applications should use the fully specified
  `Ed25519` or `Ed448` identifiers.

### Security and cryptography

- Preserved all 16 supported JOSE configurations: HS256/384/512, RS256/384/512,
  PS256/384/512, ES256, ES256K, ES384, ES512, Ed25519, Ed448 and configured
  legacy EdDSA.
- Centralized trusted algorithm descriptors and family-specific strategies.
- Preserved strict algorithm-family isolation, exact key validation, canonical
  Base64URL, duplicate-property rejection and unsupported `crit` rejection.
- Preserved bounded per-instance public-key caching with SHA-256 invalidation,
  rotation detection, clone isolation and closed failure behavior.
- Preserved the fixed validation order: structure, header, payload, signature,
  revocation and claims.
- EdDSA remains legacy and is not inferred from token data; no ML-DSA support was
  added.
- Enforced explicit `iat` when `setMaxTokenAge()` is configured and added the
  opt-in `setRequireExpiration(true)` policy.
- Enforced RFC 7519 audience types, rejected malformed present `jti` values when
  revocation is configured, and removed implicit token-creation logging.
- Corrected `clockSkew` and `validateToken()` documentation and simplified
  unsupported critical-header rejection.

### Documentation and tooling

- Added migration guidance, release notes and final security/readiness reports.
- Updated Composer metadata, PSR-4 documentation and the benchmark utility for
  the internal namespace layout.
- Documented PHP 8.6, native extension requirements, residual risks and local
  benchmark methodology.

### Validation

- 273 PHPUnit tests and 2,605 assertions pass.
- Line coverage: 90.85%.
- PHPStan, CS Fixer, Composer quality, Composer validate and Composer audit pass.
- No mutation testing was run as part of release preparation.

## Historical reports

Detailed implementation and audit reports remain in `docs/`. Earlier baseline
numbers in those reports are historical snapshots for their respective stages.
