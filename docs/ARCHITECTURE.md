# JwToken architecture

This document describes the maintainable architecture of JwToken 2.0.0. The
public API is intentionally small; implementation namespaces are internal and
must not be treated as extension points.

## Public boundary

Applications should depend on:

- `Omegaalfa\Jwtoken\JwToken` as the signing and validation facade;
- `Omegaalfa\Jwtoken\RevocationStoreInterface` for application-owned revocation;
- `Omegaalfa\Jwtoken\InMemoryRevocationStore` for process-local use;
- the documented stream types where PSR-7 integration requires them.

The constructor, public policies, key-rotation methods and the 16 supported JOSE
configurations are the compatibility boundary. Internal classes may move between
namespaces in a future major release.

## Internal namespaces

```text
Omegaalfa\Jwtoken\
├── Algorithm/   trusted descriptors, family enum and algorithm registry
├── Crypto/      signature contract, factory and family strategies
├── Keys/        validated public-key repository and bounded cache
└── Validation/  structure, header, claims, revocation and pipeline validators
```

All classes in these four namespaces are marked `@internal`. The registry is the
only source of algorithm-family, digest, curve, signature-size and RSA-PSS
parameter metadata. Strategies are selected from trusted configuration, never
from a received token header.

## Cryptographic strategy boundary

`SignatureStrategyFactory` selects one final strategy for the configured family:

- HMAC for `HS256`, `HS384` and `HS512`;
- RSA PKCS#1 v1.5 for `RS256`, `RS384` and `RS512`;
- RSA-PSS for `PS256`, `PS384` and `PS512`;
- ECDSA for `ES256`, `ES256K`, `ES384` and `ES512`;
- Ed25519 through native Sodium;
- Ed448 through native OpenSSL 3.

Legacy `EdDSA` is resolved only by the trusted `edDsaCurve` constructor
argument. It does not infer a curve from the token, signature length or key
material and does not fall back to another backend. New applications should use
`Ed25519` or `Ed448` directly.

## Validation pipeline

`TokenValidationPipeline` has a fixed order:

```text
structure → header → payload → signature → revocation → claims
```

The structure validator owns compact segmentation, strict canonical Base64URL,
JSON parsing, duplicate-property detection and the object-root Claims Set rule.
The header validator owns exact `alg`, `typ`, `kid`, `crit` and JOSE key-parameter
policy. The revocation validator runs after signature verification and before
claims. The claims validator applies configured temporal and issuer/audience/
subject policies.

Required stages cannot be skipped. Malformed input, parser failures, invalid
keys, backend failures and revocation-store failures fail closed with the
library's generic validation error. A cryptographically invalid signature or
unsatisfied policy returns `false` according to the existing API contract.

## Key repository and lifecycle

`PublicKeyRepository` is private to each `JwToken` instance. It caches only
validated OpenSSL public keys, with at most 16 entries. Cache identity includes
algorithm, family, curve and configured path; a SHA-256 digest of the current
file content is checked before reuse. Missing, unreadable, changed or invalid
files never reuse stale keys.

Key-map setters clear the instance cache. `JwToken::__clone()` clones the
repository, so cache state is not shared between clones. Private keys and raw
Ed25519 keys are not added to this public-key cache. `kid` selects only entries
from configured local maps; it cannot select a path, URL or embedded JOSE key.

## Security invariants for maintainers

Changes must preserve all of the following:

1. exact protected-header algorithm matching and family isolation;
2. rejection of `none` variants and unsupported critical headers;
3. no use of `jwk`, `jku`, `x5u` or `x5c` as key sources;
4. canonical unpadded Base64URL for all compact segments;
5. exact key type, curve, modulus and signature-size validation;
6. fixed RSA-PSS digest, MGF1 and salt parameters;
7. unchanged DER↔JOSE ECDSA conversion rules;
8. duplicate JSON-property rejection and object-root Claims Set validation;
9. fail-closed error normalization without internal detail leakage;
10. per-instance cache, rotation and clone isolation.

Do not add algorithm aliases, trial verification, token-controlled curve
selection, global key caches, remote key discovery or production cryptographic
dependencies. ML-DSA is not supported because the PHP OpenSSL key metadata does
not expose a trusted exact parameter-set identity.

## Requirements and maintenance

The package requires PHP `^8.6` and `ext-openssl`. `ext-sodium` is suggested and
is required for Ed25519 and legacy EdDSA configured with Ed25519. Ed448 and
ES256K also depend on the active OpenSSL provider and cryptographic policy.

Before changing internals, run:

```text
composer test
composer quality
composer validate --strict
composer audit --no-interaction
```

Benchmarks are environment-dependent and should be run with
`php tools/benchmark-jwt.php`. Do not include local coverage, Infection logs,
temporary key material or intermediate audit reports in a release package.
