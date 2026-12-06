<p align="center"><img src=".github/assets/jwtoken-banner.svg" alt="JwToken: strict JSON Web Tokens for PHP 8.6+" width="100%"></p>

<h1 align="center">JwToken</h1>

<p align="center">A security-focused PHP library for explicit JWT signing, verification and claim validation.</p>

<p align="center">
  <a href="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml"><img src="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/omegaalfa/jwtoken" alt="MIT license"></a>
  <a href="composer.json"><img src="https://img.shields.io/badge/PHP-8.6%2B-777BB4" alt="PHP 8.6 or newer"></a>
</p>

JwToken keeps algorithm selection, key sources and validation policy explicit. It uses PHP's OpenSSL API for asymmetric cryptography, optionally Sodium for Ed25519, and returns native PHP strings, arrays and booleans.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Algorithms](#algorithms)
- [Configuration and key rotation](#configuration-and-key-rotation)
- [Claims and validation](#claims-and-validation)
- [Revocation](#revocation)
- [Security model](#security-model)
- [Benchmarks](#benchmarks)
- [Development](#development)
- [Documentation](#documentation)
- [License](#license)

## Features

- Strict JWS/JWT parsing with canonical Base64URL and duplicate-property checks.
- Explicit algorithm-family and key-type validation to prevent algorithm confusion.
- HMAC, RSA, RSA-PSS, ECDSA, Ed25519, Ed448 and explicitly configured legacy EdDSA.
- Issuer, audience, subject, `iat`, `nbf`, `exp` and optional `jti` validation.
- Configurable clock skew, maximum token age, key rotation maps and revocation stores.
- No remote key discovery: `jwk`, `jku`, `x5u` and `x5c` are not used to resolve verification keys.

### Internal architecture

The public facade remains `Omegaalfa\\Jwtoken\\JwToken`. Internal implementation
components are organized under non-public namespaces:

- `Omegaalfa\\Jwtoken\\Algorithm`: trusted algorithm descriptors and registry;
- `Omegaalfa\\Jwtoken\\Crypto`: family-specific signing strategies and factory;
- `Omegaalfa\\Jwtoken\\Keys`: validated public-key repository and bounded cache;
- `Omegaalfa\\Jwtoken\\Validation`: fixed-order structural, header, revocation,
  claims and pipeline validation.

These components are marked `@internal`; applications should depend on the
facade, `RevocationStoreInterface` and documented public stream types rather than
internal classes. The namespace organization does not change the 16 supported
JOSE identifiers or any signing and verification guarantees.

## Requirements

- PHP `^8.6`
- `ext-openssl`
- `psr/http-message` `^1.1 || ^2.0`
- Optional `ext-sodium` for Ed25519 and legacy EdDSA configured with Ed25519

Ed448 requires an OpenSSL 3 provider with Ed448 support. RSA-PSS requires the PHP 8.6 OpenSSL API used by this package. Availability is checked explicitly; unsupported algorithms do not silently fall back.

The next major release requires PHP `8.6` or newer. `ext-openssl` is mandatory;
`ext-sodium` is optional at installation time and required only when selecting
`Ed25519` or legacy `EdDSA` configured with `Ed25519`. Ed448 requires an active
OpenSSL 3 provider. ML-DSA is intentionally not supported.

Internal classes under `Algorithm`, `Crypto`, `Keys` and `Validation` are marked
`@internal` and are not extension points. Depend on `JwToken`, the documented
revocation contracts and stream types only.

## Installation

```bash
composer require omegaalfa/jwtoken
```

## Quick start

```php
<?php

use Omegaalfa\Jwtoken\JwToken;

$secret = getenv('JWT_SECRET');
if ($secret === false) {
    throw new RuntimeException('JWT_SECRET must be configured.');
}

$jwt = new JwToken($secret, 'HS256');
$jwt->expectedIssuer = 'https://auth.example.com';
$jwt->expectedAudience = 'example-api';
$jwt->setClockSkew(30);

$token = $jwt->createToken([
    'sub' => 'user-123',
    'role' => 'editor',
    'iss' => 'https://auth.example.com',
    'aud' => 'example-api',
    'iat' => time(),
    'exp' => time() + 900,
]);

if (! $jwt->validateToken($token)) {
    throw new RuntimeException('Invalid token.');
}

$claims = $jwt->decodeToken($token);
```

`validateToken()` returns `true` for a valid token and `false` for an invalid signature. Malformed or unsupported tokens raise `InvalidArgumentException` with the generic `Invalid token.` message. `decodeToken()` returns the decoded claims as `array` and throws when the token is invalid. Keep the validation result at the trust boundary before using claims for authorization.

## Algorithms

| Family | Identifiers | Key requirements |
| --- | --- | --- |
| HMAC | `HS256`, `HS384`, `HS512` | Secret minimums are 32, 48 and 64 bytes respectively. |
| RSA | `RS256`, `RS384`, `RS512` | RSA keys of at least 2048 bits. |
| RSA-PSS | `PS256`, `PS384`, `PS512` | RSA keys of at least 2048 bits and explicit salt parameters. |
| ECDSA | `ES256`, `ES256K`, `ES384`, `ES512` | P-256, secp256k1, P-384 or P-521 as selected by the identifier. |
| Edwards | `Ed25519`, `Ed448` | Sodium for Ed25519; OpenSSL 3 Ed448 support for Ed448. |
| Legacy | `EdDSA` | Requires an explicitly configured `Ed25519` or `Ed448` curve. Prefer the specific identifiers for new systems. |

ML-DSA-44 is not enabled. PHP's native OpenSSL key metadata does not expose enough information for this package to bind the configured algorithm to the exact ML-DSA parameter set safely; signature or key lengths are not used as a substitute.

## Configuration and key rotation

Asymmetric key paths are supplied through the constructor or family-specific setters. A `kid` in the protected header selects only from the corresponding locally configured map; it never triggers network retrieval.

```php
$jwt = new JwToken('', 'RS256');
$jwt->setRsaKeyPaths(
    ['primary' => '/secure/keys/signing-private.pem'],
    ['primary' => '/secure/keys/signing-public.pem'],
);

$token = $jwt->createToken(['sub' => 'user-123'], options: ['kid' => 'primary']);
```

Available setters are `setHmacKeys()`, `setRsaKeyPaths()`, `setEd25519KeyPaths()`, `setEd448KeyPaths()` and `setEcKeyPaths()`. The public key-path properties are readable but not writable after construction.

## Claims and validation

| Policy | API | Behavior |
| --- | --- | --- |
| Issuer | `$expectedIssuer` | Validates `iss` when configured. |
| Audience | `$expectedAudience` | Accepts only a string or a JSON array containing strings; JSON objects and mixed-type arrays are rejected. |
| Subject | `$expectedSubject` | Validates `sub` when configured. |
| Clock tolerance | `setClockSkew(int)` | Configurable from 0 to 60 seconds; default is 10. |
| Token age | `setMaxTokenAge(int)` | Limits the age of `iat`; default is one year. |
| Revocation | `setRequireJtiForRevocation(bool)` | Requires a valid `jti` when revocation checking is enabled. |
| Expiration | `setRequireExpiration(bool)` | Requires `exp` during validation; defaults to `false`. |

`createToken()` normalizes the payload to claims, validates timestamps and emits a signed compact JWT. Invalid timestamps, unsupported algorithms, malformed keys and invalid claims fail explicitly.

## Revocation

Inject any implementation of `RevocationStoreInterface`:

```php
use Omegaalfa\Jwtoken\InMemoryRevocationStore;

$revoked = new InMemoryRevocationStore();
$revoked->add($jti);
$jwt->revocationStore = $revoked;
$jwt->setRequireJtiForRevocation(true);
```

The included store is in-memory and intended for process-local use. Persistent revocation belongs in an application-owned implementation.

## Security model

The library rejects `alg=none`, enforces an 8,192-byte token limit, bounds timestamp offsets, rejects unsupported critical headers and does not trust token-supplied key locations. It is a signing and validation component, not a complete identity, session or authorization system.

Review [SECURITY.md](docs/SECURITY.md) and [SECURITY_BEST_PRACTICES.md](docs/SECURITY_BEST_PRACTICES.md) before deploying it. No external security certification or audit is claimed by this README.

## Benchmarks

The reproducible benchmark is [tools/benchmark-jwt.php](tools/benchmark-jwt.php). It uses five samples, 100 iterations per sample, 20 warmup iterations and payloads of 128, 1,024 and 4,096 bytes. It reports median, p95 and operations per second; key import cost is included.

```bash
php tools/benchmark-jwt.php
```

The benchmark requires the active OpenSSL/Sodium capabilities for the full algorithm set. Run it on the target PHP and hardware; results are environment-dependent. The methodology is described in [Architecture](docs/ARCHITECTURE.md).

The final local PHP 8.6 benchmark used five samples, 100 iterations and 20
warmups. Verification medians at 128-byte payload were: HS256 105.131 µs,
RS256 181.256 µs, PS256 184.975 µs, ES256 241.325 µs, ES256K 459.360 µs,
ES384 701.014 µs, ES512 642.512 µs, Ed25519 168.856 µs, Ed448 353.943 µs,
EdDSA/Ed25519 170.201 µs and EdDSA/Ed448 344.715 µs; the complete table is in
the release readiness documentation. These are local measurements, not
performance guarantees.

## Migration to the next major release

Before upgrading, review [CHANGELOG.md](CHANGELOG.md) and
[RELEASE_NOTES.md](RELEASE_NOTES.md). The relevant breaking changes are:

- PHP `^8.6` is mandatory; PHP 8.4 and 8.5 compatibility paths are not retained.
- `pathPrivateKey` and `pathPublicKey` remain publicly readable but are no longer
  publicly writable; use the constructor and `set*KeyPaths()` methods.
- Classes moved under `@internal` namespaces are not public API. Replace direct
  imports such as `Omegaalfa\\Jwtoken\\AlgorithmRegistry` with the facade or,
  only for internal tooling, the new namespaced class.
- `EdDSA` requires an explicit trusted fifth constructor argument, `Ed25519` or
  `Ed448`; new applications should select the specific identifier instead.
- Validation remains strict: generic validation errors, canonical Base64URL,
  exact algorithm matching and no fallback for unknown `kid` are intentional.

After upgrading, run `composer validate --strict`, `composer test` and the
application's integration tests on PHP 8.6.

## Development

```bash
composer install
composer test
composer quality:stan
composer quality:cs
composer quality:mutation
```

The repository's CI workflows define the supported checks. Run benchmarks separately because they depend on local cryptographic providers and key material.

## Documentation

- [Security policy](docs/SECURITY.md)
- [Security best practices](docs/SECURITY_BEST_PRACTICES.md)
- [Release readiness report](RELEASE_READINESS_REPORT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Contributor guide](docs/CONTRIBUTING_JWT_IO.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Release notes (English)](RELEASE_NOTES.md)

## License

JwToken is released under the [MIT License](LICENSE).
