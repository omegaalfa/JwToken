# Project engineering instructions

## Cryptographic algorithm changes

For every new JWT/JWS algorithm:

1. Confirm the JOSE identifier and key/signature sizes against the applicable RFCs before coding.
2. Keep the algorithm in its own family and reject family changes from the protected `alg` header.
3. Use the PHP native cryptographic extension when available; do not implement primitives manually or add an avoidable dependency.
4. Validate key encoding, exact key sizes, signature sizes, malformed input, canonical Base64URL and unsupported aliases.
5. Add real cryptographic positive and negative PHPUnit tests, including tampering, algorithm substitution and interoperability vectors.
6. Run `composer test`, `composer quality:stan`, `composer quality:cs` and the complete `composer quality` script before considering the change complete.
7. Update the README and security documentation with the supported identifier, key format, extension requirement and limitations.

## Current scope

The supported runtime baseline is PHP 8.6. RSA-PSS uses the native six-argument OpenSSL signing and verification APIs exposed by PHP 8.6; do not reintroduce version/reflection compatibility paths for PHP 8.4 or 8.5.

The project supports the exact JOSE identifiers `Ed25519` (raw Sodium key files: 64-byte secret key and 32-byte public key) and `Ed448` (PEM keys through OpenSSL 3; RFC 8032 pure Ed448 with an empty context, 57-byte raw seed/public key, and 114-byte signature), `ES256` with PEM EC keys on `prime256v1`, `ES256K` with PEM EC keys on `secp256k1` when the active OpenSSL provider and crypto policy support it, `ES384` with PEM EC keys on `secp384r1`, `ES512` with PEM EC keys on `secp521r1`, and `PS256`/`PS384`/`PS512` only when the PHP 8.6 OpenSSL RSA-PSS API is available. `EdDSA` is supported only as a deprecated legacy identifier with a fifth constructor argument selecting exactly `Ed25519` or `Ed448`; the selection is trusted configuration, never token-derived. Keep it isolated from the fully specified identifiers, with no aliasing, fallback or trial verification, and recommend `Ed25519`/`Ed448` for new applications per RFC 9864. Ed448 requires PHP 8.4+ and an active OpenSSL 3 provider; capability is probed at runtime, with no Sodium or Ed25519 fallback. Ed25519 continues to use the unchanged Sodium backend. ES256 and ES256K use SHA-256 and 32-byte JOSE components; ES256 requires P-256 and ES256K requires secp256k1 plus its own SEC 2 group order. ES384 uses 48-byte components and 96-byte JOSE signatures; ES512 uses 66-byte components and 132-byte JOSE signatures, with the seven unused high bits rejected. All ECDSA algorithms use bounded canonical DER conversion and exact curve/order validation. ECDSA accepts mathematically valid high-S and low-S signatures and does not normalize S. Ed448 is passed directly through `openssl_sign` / `openssl_verify` with digest identifier `0`; do not preprocess the signing input or add Ed448ph/custom-context behavior. PS256 must always use SHA-256/MGF1-SHA-256 and a 32-byte salt; PS384 must always use SHA-384/MGF1-SHA-384 and a 48-byte salt; PS512 must always use SHA-512/MGF1-SHA-512 and a 64-byte salt. All RSA-PSS and RS algorithms require RSA keys of at least 2048 bits. The consolidated audit and hardening passes on 2026-12-04 confirmed RFC 7518 HMAC minimums (32/48/64 bytes), RSA modulus/type validation for RS256/384/512, generic validation for non-object headers, duplicate JSON property rejection, optional strict subject validation and optional mandatory-jti revocation. The pre-ES256K mutation baseline was 1,139 mutants, 858 killed, 275 surviving, 6 timeouts, 0 errors and 75% MSI. Comparative benchmark and PHP 8.4 runtime remain unavailable; the local full PHPUnit suite requires PHP 8.6 for its RSA-PSS test classes. ECDSA and Ed448 targeted suites are compatible with PHP 8.5+.

ML-DSA-44 was evaluated on PHP 8.6.0/OpenSSL 3.5.5 but is not supported: PHP's OpenSSL extension imports and operates ML-DSA keys, yet `openssl_pkey_get_details()` returns `type = -1` for ML-DSA-44, -65 and -87. Do not infer the parameter set from key/signature lengths or enable an ML-DSA JOSE identifier until PHP exposes an exact trusted key type (or a separately approved design establishes equivalent validation without a complex hand-written ASN.1 parser). See `docs/MLDSA44_IMPLEMENTATION_REPORT.md`.

## Internal architecture

The public compatibility boundary remains `Omegaalfa\Jwtoken\JwToken`,
`RevocationStoreInterface`, `InMemoryRevocationStore` and the documented stream
types. Internal components are organized as follows:

- `Omegaalfa\Jwtoken\Algorithm`: `AlgorithmDescriptor`, `AlgorithmFamily` and
  `AlgorithmRegistry`;
- `Omegaalfa\Jwtoken\Crypto`: `SignatureStrategy`, its six family strategies
  and `SignatureStrategyFactory`;
- `Omegaalfa\Jwtoken\Keys`: `PublicKeyRepository`;
- `Omegaalfa\Jwtoken\Validation`: structural, header, claims, revocation and
  fixed-order pipeline validators.

Internal classes use `@internal` and are not extension points. Do not infer
algorithm selection from token headers, add aliases, bypass the fixed validation
pipeline or introduce dependencies between validators and `JwToken`. Preserve
the per-instance key-cache and clone isolation when changing internals.
