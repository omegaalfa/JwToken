# JwToken

JwToken is a PHP library for explicit JWT signing, verification and Claims Set validation.

<p>
  <a href="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml"><img src="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/omegaalfa/jwtoken" alt="MIT license"></a>
  <a href="composer.json"><img src="https://img.shields.io/badge/PHP-8.6%2B-777BB4" alt="PHP 8.6 or newer"></a>
  <a href="https://packagist.org/packages/omegaalfa/jwtoken"><img src="https://img.shields.io/packagist/v/omegaalfa/jwtoken.svg" alt="Latest stable version"></a>
  <a href="https://packagist.org/packages/omegaalfa/jwtoken"><img src="https://img.shields.io/packagist/dm/omegaalfa/jwtoken.svg" alt="Monthly downloads"></a>
</p>

[Português](docs/README_pt.md)

## Contents

- [Features](#features)
- [Requirements and installation](#requirements)
- [Quick start](#quick-start)
- [Supported JOSE identifiers](#supported-jose-identifiers)
- [Configuration and key rotation](#configuration-and-key-rotation)
- [Claims and revocation](#claims-and-validation-policies)
- [Security model](#security-model)
- [Benchmarks](#benchmarks)
- [Migration and development](#migration-to-200)

The library keeps algorithm selection, key sources and validation policies explicit. It uses PHP's native OpenSSL API for asymmetric algorithms and Sodium for Ed25519 when that extension is available.

## Features

- Strict compact JWS parsing with canonical, unpadded Base64URL and duplicate-property rejection.
- Exact algorithm-family, key-type and signature-size validation, with no algorithm fallback.
- HMAC, RSA, RSA-PSS, ECDSA, Ed25519, Ed448 and explicitly configured legacy EdDSA.
- Configurable issuer, audience, subject, temporal-claim and revocation policies.
- Local `kid` rotation maps and a bounded, per-instance public-key cache; token headers never select remote or embedded keys.

## Requirements

- PHP `^8.6`
- `ext-openssl`
- `psr/http-message` `^2.0`
- `ext-sodium` only when using `Ed25519` or legacy `EdDSA` configured for `Ed25519`

No third-party cryptographic library is required. `psr/http-message` is a required runtime dependency for the documented stream types; it is not a cryptographic backend.

Ed448 requires an active OpenSSL 3 provider. RSA-PSS uses the native PHP 8.6 OpenSSL API with explicit digest, MGF1 and salt parameters. ES256K also depends on provider and crypto-policy support for secp256k1. Unsupported backends fail explicitly; there is no fallback to another algorithm.

ML-DSA is not supported. PHP's OpenSSL metadata does not currently expose a trusted exact ML-DSA parameter-set identity for this library.

## Installation

```bash
composer require omegaalfa/jwtoken
```

## Quick start

This example uses HS256 and can be run from a Composer-installed project:

```php
<?php
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Omegaalfa\Jwtoken\JwToken;

$jwt = new JwToken(random_bytes(32), 'HS256');
$jwt->expectedIssuer = 'https://auth.example.com';
$jwt->expectedAudience = 'example-api';
$token = $jwt->createToken(['iss' => 'https://auth.example.com', 'aud' => 'example-api', 'sub' => 'user-123']);

if (!$jwt->validateToken($token)) {
    throw new RuntimeException('Invalid token.');
}

$claims = $jwt->decodeToken($token);
```

`validateToken()` returns `true` for a valid token and `false` for a cryptographically invalid signature or an unsatisfied claim policy. Malformed or unsupported input raises `InvalidArgumentException` with the generic `Invalid token.` message. `decodeToken()` returns the Claims Set as an array and raises when the compact token is malformed; it does not verify the signature and must never replace `validateToken()` at an authentication or authorization boundary.

The quick-start secret is generated only for the example process. Production applications must load a persistent high-entropy secret from a secret manager or protected environment/configuration store, and must not regenerate it on every request.

## Supported JOSE identifiers

The library supports 16 JOSE identifiers across 17 algorithm configurations. `EdDSA` is one legacy identifier with two explicitly configured curve options.

| Identifier | Backend and parameters | Key and signature requirements |
| --- | --- | --- |
| `HS256` | HMAC-SHA-256 | Secret of at least 32 bytes; raw 32-byte MAC |
| `HS384` | HMAC-SHA-384 | Secret of at least 48 bytes; raw 48-byte MAC |
| `HS512` | HMAC-SHA-512 | Secret of at least 64 bytes; raw 64-byte MAC |
| `RS256` | RSA PKCS#1 v1.5 with SHA-256 | RSA key of at least 2048 bits |
| `RS384` | RSA PKCS#1 v1.5 with SHA-384 | RSA key of at least 2048 bits |
| `RS512` | RSA PKCS#1 v1.5 with SHA-512 | RSA key of at least 2048 bits |
| `PS256` | RSA-PSS, SHA-256, MGF1-SHA-256, 32-byte salt | RSA key of at least 2048 bits |
| `PS384` | RSA-PSS, SHA-384, MGF1-SHA-384, 48-byte salt | RSA key of at least 2048 bits |
| `PS512` | RSA-PSS, SHA-512, MGF1-SHA-512, 64-byte salt | RSA key of at least 2048 bits |
| `ES256` | ECDSA P-256 with SHA-256 | PEM EC key; 64-byte JOSE signature |
| `ES256K` | ECDSA secp256k1 with SHA-256 | PEM EC key; 64-byte JOSE signature |
| `ES384` | ECDSA P-384 with SHA-384 | PEM EC key; 96-byte JOSE signature |
| `ES512` | ECDSA P-521 with SHA-512 | PEM EC key; 132-byte JOSE signature |
| `Ed25519` | Native Sodium Ed25519 | Raw 64-byte secret key, 32-byte public key and 64-byte signature |
| `Ed448` | Native OpenSSL 3 pure Ed448, empty context | PEM key and 114-byte signature |
| `EdDSA` | Legacy identifier; explicitly configured as `Ed25519` or `Ed448` | Uses the selected curve only; no inference or fallback |

ECDSA signatures use the library's bounded DER-to-JOSE conversion and exact curve validation. High-S and low-S mathematically valid signatures are accepted without normalization. New applications should use `Ed25519` or `Ed448` instead of legacy `EdDSA`.

## Configuration and key rotation

The public facade is `Omegaalfa\Jwtoken\JwToken`:

```php
new JwToken(
    string $secretKey,
    string $algorithm = 'HS256',
    string $pathPrivateKey = '',
    string $pathPublicKey = '',
    ?string $edDsaCurve = null,
)
```

For asymmetric algorithms, the constructor paths must exist and contain compatible keys. `setRsaKeyPaths()`, `setEcKeyPaths()`, `setEd448KeyPaths()` and `setEd25519KeyPaths()` configure local `kid` maps after a valid base configuration has been created. `setHmacKeys()` configures HMAC rotation keys.

When signing, pass a `kid` through the `options` array of `createToken()`. During verification, the protected `kid` can select only a matching configured local entry. Unknown or malformed values fail closed; they are never interpreted as paths, URLs or key material. Updating a key map clears the instance cache. Cloning keeps cache state isolated between instances.

The public key-path properties remain readable but are no longer publicly writable in 2.0.0. Private keys are never part of the public-key cache.

This complete example generates temporary RSA material for demonstration, signs with a configured `kid`, verifies the token and removes the files. Production applications should use persistent, access-controlled key files or an application-owned key-management integration instead.

```php
<?php
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Omegaalfa\Jwtoken\JwToken;

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
if (!$key instanceof OpenSSLAsymmetricKey || !openssl_pkey_export($key, $privatePem)) {
    throw new RuntimeException('Unable to create temporary RSA key.');
}
$details = openssl_pkey_get_details($key);
$publicPem = is_array($details) && is_string($details['key'] ?? null) ? $details['key'] : null;
if ($publicPem === null) {
    throw new RuntimeException('Unable to export temporary RSA public key.');
}
$privatePath = tempnam(sys_get_temp_dir(), 'jwtoken-private-');
$publicPath = tempnam(sys_get_temp_dir(), 'jwtoken-public-');
if (!is_string($privatePath) || !is_string($publicPath)) {
    throw new RuntimeException('Unable to create temporary key paths.');
}
file_put_contents($privatePath, $privatePem);
file_put_contents($publicPath, $publicPem);

try {
    $jwt = new JwToken('', 'RS256', $privatePath, $publicPath);
    $jwt->setRsaKeyPaths(['primary' => $privatePath], ['primary' => $publicPath]);
    $token = $jwt->createToken(['sub' => 'asymmetric-example'], options: ['kid' => 'primary']);
    if (!$jwt->validateToken($token)) {
        throw new RuntimeException('Temporary RSA token did not validate.');
    }
} finally {
    unlink($privatePath);
    unlink($publicPath);
}
```

## Claims and validation policies

| Policy | Public API | Behavior |
| --- | --- | --- |
| Issuer | `$expectedIssuer` | Requires an exact `iss` string when configured. |
| Subject | `$expectedSubject` | Requires an exact `sub` string when configured. |
| Audience | `$expectedAudience` | Accepts one string or a JSON array containing only strings; objects and mixed-type arrays are rejected. |
| Clock skew | `setClockSkew(int $seconds)` | Accepts 0–60 seconds; default is 10. |
| Maximum age | `setMaxTokenAge(int $seconds)` | Requires `iat` and rejects tokens older than the configured age; minimum is 60 seconds. |
| Expiration | `setRequireExpiration(bool $required)` | Requires `exp` when enabled; default is `false`. |
| Revocation | `setRequireJtiForRevocation(bool $required)` | Requires a valid `jti` when a revocation store is configured and the flag is enabled. |

Present `exp`, `nbf` and `iat` values must be integer NumericDates. A configured revocation store rejects an explicitly present `jti` that is not a 16–128-character string. The validation pipeline checks structure, header, payload, signature, revocation and claims in that fixed order.

`createToken()` adds missing `exp`, `iat` and `jti` values, while preserving valid supplied values. It validates timestamps and emits a signed compact JWT.

## Revocation

`RevocationStoreInterface` is application-extensible. The included store is process-local:

```php
<?php
declare(strict_types=1);

use Omegaalfa\Jwtoken\InMemoryRevocationStore;
use Omegaalfa\Jwtoken\JwToken;

$jti = 'revoked-token-0001';
$jwt = new JwToken(random_bytes(32), 'HS256');
$token = $jwt->createToken(['jti' => $jti]);
$jwt->revocationStore = new InMemoryRevocationStore([$jti]);
$jwt->setRequireJtiForRevocation(true);

if ($jwt->validateToken($token)) {
    throw new RuntimeException('Revocation check failed.');
}
```

Use an application-owned implementation for persistent or distributed revocation. The example secret is process-local and must not be used as production key storage. This library does not provide replay prevention, rate limiting, identity management or authorization decisions.

## Security model

The library rejects `alg=none` variants, family-changing algorithm headers, unsupported `crit` declarations, non-canonical Base64URL, duplicate JSON properties, token-supplied key locations (`jwk`, `jku`, `x5u`, `x5c`) and unknown `kid` fallbacks. It enforces an 8,192-byte compact-token limit and normalizes malformed validation failures to a generic error.

The internal `Algorithm`, `Crypto`, `Keys` and `Validation` namespaces are marked `@internal` and are not extension points. No external certification or independent security guarantee is claimed.

Read [SECURITY.md](docs/SECURITY.md) and [SECURITY_BEST_PRACTICES.md](docs/SECURITY_BEST_PRACTICES.md) before deployment.

## Benchmarks

The reproducible benchmark is [tools/benchmark-jwt.php](tools/benchmark-jwt.php):

```bash
php tools/benchmark-jwt.php
```

It runs on PHP 8.6 with five samples, 100 iterations per sample, 20 warmup iterations and payloads of 128, 1,024 and 4,096 bytes. It reports signing and verification medians, p95 sample values and measured operations per second for all 16 identifiers, including both explicit EdDSA curve configurations. Verification samples are warm-cache measurements; the script does not publish a separate cold-cache/import benchmark.

The following verification medians are from one local run at a 128-byte payload on PHP 8.6.0, OpenSSL 3.5.5 and Sodium 1.0.18:

| Identifier | Median µs/op |
| --- | ---: |
| HS256 | 105.513 |
| HS384 | 104.709 |
| HS512 | 104.744 |
| RS256 | 183.526 |
| RS384 | 183.637 |
| RS512 | 182.174 |
| PS256 | 189.807 |
| PS384 | 187.061 |
| PS512 | 191.238 |
| ES256 | 279.325 |
| ES256K | 481.092 |
| ES384 | 686.512 |
| ES512 | 636.460 |
| Ed25519 | 169.857 |
| Ed448 | 343.903 |
| EdDSA (`Ed25519` / `Ed448`) | 168.207 / 348.661 |

These are local measurements, not performance guarantees. Key generation and benchmark environment can materially affect results.

## Migration to 2.0.0

- PHP `^8.6` is required; PHP 8.4 and 8.5 compatibility paths are not retained.
- `pathPrivateKey` and `pathPublicKey` are readable but no longer publicly writable. Use the constructor or the family-specific key-path setters.
- Internal classes moved under `Algorithm`, `Crypto`, `Keys` and `Validation` are not public extension points.
- Legacy `EdDSA` requires the fifth constructor argument to be exactly `Ed25519` or `Ed448`. Prefer the specific identifier for new applications.
- Validation is stricter for canonical Base64URL, exact algorithms, JSON claims, `kid`, critical headers and revocation policies.
- Applications using `setMaxTokenAge()` must issue tokens with `iat`. Applications may require `exp` with `setRequireExpiration(true)`.

Review [CHANGELOG.md](CHANGELOG.md) and [RELEASE_NOTES.md](RELEASE_NOTES.md), then run:

```bash
composer validate --strict
composer test
```

## Development

```bash
composer install
composer test
composer quality:stan
composer quality:cs
composer quality
composer validate --strict
composer audit
```

Mutation testing is available through `composer quality:mutation` but is intentionally separate from the normal quality command.

## Documentation

- [Security policy](docs/SECURITY.md)
- [Security best practices](docs/SECURITY_BEST_PRACTICES.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Release notes](RELEASE_NOTES.md)
- [Changelog](CHANGELOG.md)

## License

JwToken is released under the [MIT License](LICENSE), as declared by `composer.json` and `LICENSE`.
