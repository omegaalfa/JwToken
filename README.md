# JwToken

![PHP 8.4+](https://img.shields.io/badge/php-8.4%2B-777777?style=flat-square) ![License MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square) ![Security Audit](https://img.shields.io/badge/security-audited-green?style=flat-square) ![RFC 7515/7519](https://img.shields.io/badge/RFC%207515%20%2F%207519-hardened-blue?style=flat-square)

JwToken is a production-ready PHP library for signing, validating and rotating JSON Web Tokens (JWTs) while keeping strict claim checks and clear error handling.

> ✅ **Security audited** – RFC 7515 parsing controls reviewed, with strict algorithm, header and Base64URL validation. See the scope and limitations below.

## What's New in version

- ✅ **Enhanced security**: Strict JWT/JWS parsing and defensive validation are covered by automated security tests
- ✅ **Stricter validations**: `iat`, `nbf`, `exp` validated during token creation
- ✅ **Kid format enforcement**: `kid` must match `/^[a-zA-Z0-9_-]{1,64}$/`
- ✅ **jti length validation**: Between 16-128 characters (prevents brute-force)
- ✅ **Reduced clock skew**: Maximum reduced from 300s to 60s for better security
- ✅ **Timestamp protection**: MAX_TIMESTAMP_OFFSET prevents tokens older than 10 years
- ✅ **Consistent error messages**: Generic errors prevent information disclosure
- ✅ **API improvements**: Configure `expectedIssuer`, `expectedAudience` and `setClockSkew()` explicitly
- ✅ **RFC 7515 hardening**: Unsupported critical headers are rejected and Base64URL segments must be canonical.
- ✅ **JOSE key-source isolation**: `jwk`, `jku`, `x5u` and `x5c` are never used to resolve verification keys.


## Why use JwToken?

| Pillar | What it delivers |
 | --- | --- |
| **Robust validation** | Strict `exp`, `nbf`, `iat`, `iss`, `aud` checks plus configurable clock skew to prevent replay attacks. |
| **Crypto flexibility** | Supports **HS256/384/512** (HMAC), **RS256/384/512** (RSA), **PS256/PS384/PS512** (RSA-PSS), **ES256/ES256K/ES384/ES512** (ECDSA P-256/secp256k1/P-384/P-521), **Ed25519**, **Ed448**, and legacy **EdDSA** with an explicitly configured curve. |
| **Revocation ready** | Inject a `RevocationStoreInterface` implementation to block stolen tokens by their `jti`. |
| **Telemetry-friendly** | Errors throw specific exceptions that can be mapped to observability pipelines.
| **Security hardened** | Defenses against timing attacks, algorithm confusion, replay risks and unsafe JOSE header handling. |

### Supported Algorithms

**HMAC (Symmetric):**
- `HS256` - HMAC with SHA-256 (requires ≥32 byte secret)
- `HS384` - HMAC with SHA-384 (requires ≥48 byte secret)
- `HS512` - HMAC with SHA-512 (requires ≥64 byte secret)

**RSA (Asymmetric):**
- `RS256` - RSA with SHA-256 (requires ≥2048 bit keys, recommended)
- `RS384` - RSA with SHA-384 (requires ≥2048 bit keys, higher security)
- `RS512` - RSA with SHA-512 (requires ≥2048 bit keys, maximum security)

All RS* variants reject non-RSA keys and RSA moduli below 2048 bits during signing and verification.

**RSA-PSS (Asymmetric):**
- `PS256` - RSASSA-PSS with SHA-256, MGF1-SHA-256 and exactly 32-byte salt (requires PHP 8.6 runtime and RSA keys ≥2048 bits)
- `PS384` - RSASSA-PSS with SHA-384, MGF1-SHA-384 and exactly 48-byte salt (requires PHP 8.6 runtime and RSA keys ≥2048 bits)
- `PS512` - RSASSA-PSS with SHA-512, MGF1-SHA-512 and exactly 64-byte salt (requires PHP 8.6 runtime and RSA keys ≥2048 bits)

**ECDSA (Asymmetric):**
- `ES256` - ECDSA using NIST P-256 (`prime256v1`) and SHA-256
- JOSE signatures are encoded as fixed-size `R || S` values of 64 bytes; OpenSSL PEM keys are converted from/to DER internally.
- `ES256K` - ECDSA using `secp256k1` and SHA-256 (RFC 8812 §3.2); it is distinct from ES256 and only available when the active OpenSSL backend permits secp256k1.
- ES256K JOSE signatures are fixed-size `R || S` values of 64 bytes (32 bytes per component); the unpadded Base64URL segment is 86 characters. The curve identity and secp256k1 group order are validated exactly.
- `ES384` - ECDSA using NIST P-384 (`secp384r1`) and SHA-384
- JOSE signatures are encoded as fixed-size `R || S` values of 96 bytes (48 bytes per component); OpenSSL PEM keys are converted from/to DER internally.
- `ES512` - ECDSA using NIST P-521 (`secp521r1`) and SHA-512
- JOSE signatures are encoded as fixed-size `R || S` values of 132 bytes (66 bytes per component); the seven unused high bits of each component are rejected.

**Edwards-curve (Asymmetric):**
- `Ed25519` - Ed25519 with the exact RFC 9864 JOSE identifier (requires `ext-sodium`)
- `Ed448` - the Ed448 parameter set with the fully specified RFC 9864 JOSE identifier (requires PHP 8.4+ and active OpenSSL 3 Ed448 support)
- `EdDSA` - legacy/deprecated polymorphic identifier; requires explicit trusted `Ed25519` or `Ed448` curve configuration and never selects a curve from token data.

**Post-quantum status:** ML-DSA-44 is not currently supported. OpenSSL 3.5.5 can perform ML-DSA operations, but PHP's native OpenSSL API reports ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys as unknown (`type = -1`). JwToken cannot safely bind a configured ML-DSA-44 algorithm to the exact key parameter set through the exposed PHP key metadata. See [MLDSA44_IMPLEMENTATION_REPORT.md](MLDSA44_IMPLEMENTATION_REPORT.md); no ML-DSA identifier is enabled.

## Installation

 ```bash
 composer require omegaalfa/jwtoken
 ```

`ext-sodium` is optional for the package and is required for `Ed25519` and `EdDSA` configured with Ed25519. Ed448 uses `ext-openssl` and requires an active OpenSSL 3 provider that supports Ed448; otherwise selection fails explicitly without fallback. PEM private keys (normally PKCS#8) and public keys (normally SubjectPublicKeyInfo) are parsed and type-checked by OpenSSL. ES256K also has an active-provider requirement. PS256, PS384 and PS512 require the PHP 8.6 OpenSSL API with explicit RSA-PSS salt-length support; each unavailable algorithm fails explicitly while the others remain available.

### Legacy `EdDSA`

RFC 9864 [deprecates the polymorphic `EdDSA` identifier](https://www.rfc-editor.org/rfc/rfc9864.html) in favor of identifiers that fully specify the algorithm. Prefer `Ed25519` or `Ed448` for new applications. [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html) defines EdDSA with Ed25519 and Ed448 keys. This compatibility mode requires the curve to be selected explicitly in trusted application configuration; the protected header must still contain exactly `EdDSA`, and neither the header nor signature length can choose a backend.

```php
$jwt = new JwToken(
    secretKey: 'unused',
    algorithm: 'EdDSA',
    pathPrivateKey: $privateKeyPath,
    pathPublicKey: $publicKeyPath,
    edDsaCurve: 'Ed25519', // or 'Ed448'
);
```

The selected curve uses the same key encodings, validation, availability checks and `kid` rotation map as its fully specified identifier. There is no aliasing, fallback, or attempt to verify with the other curve. RFC 8037 defines `EdDSA` for Ed25519/Ed448 keys; RFC 9864 deprecates this polymorphic registration.

## HS256 quick start

The following snippet creates a token and validates it against issuer and audience hints.

 ```php
 use Omegaalfa\Jwtoken\JwToken;

 $secret = getenv('JWT_SECRET');
 if ($secret === false) {
     throw new RuntimeException('JWT_SECRET must be configured');
 }

 $jwt = new JwToken($secret, 'HS256');
 $jwt->expectedIssuer = 'https://auth.example.com';
 $jwt->expectedAudience = 'example-api';
 $jwt->setClockSkew(30); // padrão: 10s, máximo: 60s

 $payload = [
     'sub' => 'user-123',
     'name' => 'Sophia',
     'email' => 'sophia@example.com',
     'role' => 'editor',
     'iat' => time(),
     'exp' => time() + 900,
 ];

 $token = $jwt->createToken($payload);

 if ($jwt->validateToken($token)) {
     $claims = $jwt->decodeToken($token);
     printf("Token is valid for %s (%s)\n", $claims['name'], $claims['sub']);
 }
 ```

## Claim-driven validation template

Reuse this pattern in controllers or middlewares when decoding user tokens:

 ```php
 try {
     $jwt->expectedIssuer = 'https://auth.example.com';
     $jwt->expectedAudience = 'example-api';
     $jwt->setClockSkew(60); // máximo permitido

     if (! $jwt->validateToken($tokenFromHeader)) {
         throw new RuntimeException('Token validation failed');
     }
 
     $user = $jwt->decodeToken($tokenFromHeader);
     // check custom claims before granting access
     if ($user['role'] !== 'admin') {
         throw new RuntimeException('insufficient role');
     }
 } catch (Exception $ex) {
     // map to HTTP 401/403 as needed
 }
 ```

## Claim reference

| Claim | Description |
 | --- | --- |
| `exp` | Expiration time; token fails after this timestamp. |
| `nbf` | Not before; rejects tokens used too early. |
| `iat` | Issued-at; use with clock skew tolerance for clock drift. |
| `iss` | Issuer; matches `expectedIssuer`. |
| `aud` | Audience; matches `expectedAudience`. |
| `jti` | JWT ID; auto-generated if missing and used for revocation. |
| `kid` | Key ID; identifies which key signed the token (alphanumeric, 1-64 chars). |

## JOSE header and Base64URL validation

`validateToken()` applies strict checks before signature verification:

- `alg` must be present, must not be `none`, and must exactly match the algorithm configured in the `JwToken` instance.
- The configured algorithm may use the historical case-normalization behavior for compatibility, but the received JOSE `alg` value is compared strictly and must use the official capitalization.
- `typ` must be `JWT`.
- Duplicate JSON property names are rejected in the JOSE header and JWT payload, including names equivalent after JSON Unicode escape decoding.
- If `crit` is present, it must be a non-empty list of understood critical parameters. This library currently supports no critical extensions, so tokens declaring `crit` are rejected, including `crit: []` and `crit: ["b64"]`.
- Key selection uses only the configured local secret/key paths and the validated `kid`. Header parameters `jwk`, `jku`, `x5u` and `x5c` are not fetched, parsed or trusted.
- Header, payload and signature segments accept only unpadded Base64URL (`A-Z`, `a-z`, `0-9`, `-`, `_`). Whitespace, `+`, `/`, `=` and non-canonical trailing bits are rejected.

`decodeToken()` only decodes the payload. It does not authenticate a token; always call `validateToken()` first.

### Optional subject validation

Set `$jwt->expectedSubject` when a consumer requires a specific `sub`. The comparison is strict, case-sensitive and does not trim, cast, normalize or interpret patterns. When it is `null`, tokens without `sub` remain compatible with the previous behavior.

### Temporal Claim Validation

JwToken validates temporal claims both during token **creation** and **validation**:

**During createToken():**
- `iat` (issued-at): Must be a positive integer not exceeding current time + 10 years
- `nbf` (not-before): Must be a positive integer not exceeding current time + 10 years
- `exp` (expiration): Must be a positive integer not exceeding current time + 10 years
- `nbf` cannot be greater than `exp` when both are present

**During validateToken():**
- `exp`: Token is rejected if current time > exp (with clock skew tolerance)
- `nbf`: Token is rejected if current time < nbf (with clock skew tolerance)
- `iat`: Validated if present (with clock skew tolerance)

This dual validation prevents creation of tokens with unrealistic timestamps and ensures runtime validation respects clock drift.

## HMAC key rotation with `kid`

Maintaining multiple HMAC secrets lets you rotate without invalidating traffic immediately.

 ```php
 $jwt = new JwToken('current-secret', 'HS256');
 $jwt->setHmacKeys([
     'v1' => random_bytes(32),
     'v2' => random_bytes(32),
 ]);

 $token = $jwt->createToken($payload, 120, ['kid' => 'v2']);

 // Request validation automatically resolves `kid`
 $jwt->validateToken($token);
 ```

### Key ID (`kid`) Validation

The `kid` (Key ID) claim is strictly validated:

- **Format**: Must match `/^[a-zA-Z0-9_-]{1,64}$/` (alphanumeric, underscore, hyphen only)
- **Length**: Between 1 and 64 characters
- **Validation**: Occurs during both token creation and validation
- **Security**: Prevents path traversal and injection attacks via malicious kid values

If a header has no `kid`, the configured default key is used. An unknown or malformed `kid` is rejected and never falls back to another key.

## RSA usage (RS256, RS384, RS512)

When you need public/private key pairs, provide the PEM files and let JwToken verify signatures with OpenSSL. JwToken supports three RSA signature algorithms:

- **RS256** - RSA with SHA-256 (most common)
- **RS384** - RSA with SHA-384 (higher security)
- **RS512** - RSA with SHA-512 (maximum security)

 ```php
 // Using RS256
 $jwt = new JwToken(
     secretKey: 'unused-for-rs',
     algorithm: 'RS256',
     pathPrivateKey: __DIR__ . '/keys/private.pem',
     pathPublicKey: __DIR__ . '/keys/public.pem'
 );

 // Or using RS384 for higher security
 $jwt = new JwToken(
     secretKey: 'unused-for-rs',
     algorithm: 'RS384',
     pathPrivateKey: __DIR__ . '/keys/private.pem',
     pathPublicKey: __DIR__ . '/keys/public.pem'
 );

 // Or using RS512 for maximum security
 $jwt = new JwToken(
     secretKey: 'unused-for-rs',
     algorithm: 'RS512',
     pathPrivateKey: __DIR__ . '/keys/private.pem',
     pathPublicKey: __DIR__ . '/keys/public.pem'
 );

 $token = $jwt->createToken($payload);
 if ($jwt->validateToken($token)) {
     $claims = $jwt->decodeToken($token);
 }
 ```

  Ensure your `.pem` files use at least 2048-bit RSA keys stored outside the document root (e.g. `storage/keys` or a protected volume).

## Ed25519 usage

Ed25519 uses PHP's native `ext-sodium` implementation. Key files are raw binary files: a 64-byte Sodium secret key for signing and a 32-byte public key for verification. PEM, text, hex and Base64-wrapped key files are intentionally rejected.

```php
$keyPair = sodium_crypto_sign_keypair();
file_put_contents(__DIR__ . '/keys/ed25519.private', sodium_crypto_sign_secretkey($keyPair));
file_put_contents(__DIR__ . '/keys/ed25519.public', sodium_crypto_sign_publickey($keyPair));

$jwt = new JwToken(
    secretKey: 'unused-for-ed25519',
    algorithm: 'Ed25519',
    pathPrivateKey: __DIR__ . '/keys/ed25519.private',
    pathPublicKey: __DIR__ . '/keys/ed25519.public'
);

$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

For key rotation with `kid`, register matching private/public raw key paths with `setEd25519KeyPaths()`. Embedded JOSE key parameters are never trusted.

## PS256 usage

PS256 is distinct from RS256: it uses RSASSA-PSS padding, SHA-256 for the message hash, MGF1 with SHA-256, and a salt of exactly 32 bytes. It accepts PEM-encoded RSA keys with a modulus of at least 2048 bits. The implementation does not use automatic salt sizing and never falls back to PKCS#1 v1.5.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
    'private_key_bits' => 2048,
]);
if ($keyPair === false) {
    throw new RuntimeException('Unable to generate an RSA key pair.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Unable to export the RSA public key.');
}

file_put_contents(__DIR__ . '/keys/ps256.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/ps256.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'unused-for-ps256',
    algorithm: 'PS256',
    pathPrivateKey: __DIR__ . '/keys/ps256.private.pem',
    pathPublicKey: __DIR__ . '/keys/ps256.public.pem'
);

$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

PS256, PS384 and PS512 use the same `setRsaKeyPaths()` rotation API as RS256. Each variant fixes its own hash, MGF1 hash and salt: 32, 48 and 64 bytes respectively. A `kid` that is unknown or malformed is rejected and cannot select a fallback key. PS512 does not provide 512 bits of security; its name identifies SHA-512 in the JOSE algorithm family.

## ES256 usage

ES256 uses the native PHP OpenSSL extension with ECDSA on NIST P-256 (`prime256v1`) and SHA-256. Private and public keys must be PEM-encoded EC keys on exactly this curve; RSA, Ed25519, secp256k1, P-384 and P-521 keys are rejected.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'prime256v1',
]);
if ($keyPair === false) {
    throw new RuntimeException('Unable to generate a P-256 key pair.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Unable to export the P-256 public key.');
}

file_put_contents(__DIR__ . '/keys/es256.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es256.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'unused-for-es256',
    algorithm: 'ES256',
    pathPrivateKey: __DIR__ . '/keys/es256.private.pem',
    pathPublicKey: __DIR__ . '/keys/es256.public.pem'
);

$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

For rotation, register matching PEM pairs with `setEcKeyPaths()` and select a validated `kid`. The implementation does not enforce low-S normalization: RFC 7518 defines the JOSE value as `R || S`, and OpenSSL/JOSE interoperability is preserved by accepting valid ECDSA signatures without an additional non-normative low-S policy.

## ES256K usage

ES256K is the RFC 8812 algorithm identifier for ECDSA over `secp256k1` with SHA-256. It is not an alias for ES256: ES256 uses P-256 (`prime256v1`), and the library rejects keys on the other algorithm's curve. OpenSSL must expose the curve through its active provider and crypto policy; the library probes actual key generation when ES256K is selected and throws an explicit `InvalidArgumentException` if the backend cannot use it. There is no fallback to ES256.

Private and public key files must be PEM EC keys on exactly `secp256k1`. OpenSSL signatures are DER internally; JwToken converts them to canonical JOSE `R || S`, with exactly 32 bytes per component and the secp256k1 subgroup order checked. The resulting raw signature is 64 bytes and its unpadded Base64URL JWT segment is 86 characters.

```php
$keyPair = @openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp256k1',
]);
if ($keyPair === false) {
    throw new RuntimeException('The active OpenSSL backend cannot generate secp256k1 keys.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Unable to export the secp256k1 public key.');
}

file_put_contents(__DIR__ . '/keys/es256k.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es256k.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'unused-for-es256k',
    algorithm: 'ES256K',
    pathPrivateKey: __DIR__ . '/keys/es256k.private.pem',
    pathPublicKey: __DIR__ . '/keys/es256k.public.pem',
);

$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

Key rotation uses the same `setEcKeyPaths()` API as other ECDSA algorithms:

```php
$jwt->setEcKeyPaths(
    ['current' => __DIR__ . '/keys/es256k.private.pem'],
    ['current' => __DIR__ . '/keys/es256k.public.pem'],
);
$token = $jwt->createToken(['sub' => 'user-123'], 120, ['kid' => 'current']);
$valid = $jwt->validateToken($token);
```

The implementation accepts mathematically valid ECDSA signatures with `1 <= R,S < n`; it does not require low-S or normalize S during verification. This is JOSE signing and verification only: there is no recovery ID, public-key recovery, blockchain transaction format, or Keccak hashing. RFC 8812 §3.2 specifies ES256K; SEC 2 §2.4.1 supplies the curve parameters and group order. RFC 7518 §3.4 defines the JOSE ECDSA `R || S` representation used for the 32-byte components.

## Ed448 usage

`Ed448` is the fully specified JOSE algorithm identifier from RFC 9864, using the Ed448 parameter set in RFC 8032. It is distinct from the older polymorphic `EdDSA` identifier, `Ed25519`, `X448` and `Ed448ph`. JwToken passes the original JWS signing input to PHP's OpenSSL API using digest identifier `0`, which invokes pure Ed448 with the empty context and SHAKE256 internally. It does not prehash the input, use a custom context, or use Sodium.

Ed448 requires PHP 8.4+ with `ext-openssl`, OpenSSL 3+, and an active provider that can generate, sign and verify Ed448. The library probes those operations when the algorithm is selected and throws an explicit `InvalidArgumentException` if unavailable. Other algorithms remain usable. Configure PEM keys through the existing key-path constructor arguments; OpenSSL exports the private key as PKCS#8 and the public key as SubjectPublicKeyInfo. OpenSSL must report the exact Ed448 key type; Ed25519, X448, X25519, RSA, DSA and EC keys are rejected.

The RFC 8032 private seed and public key are each 57 raw bytes. JwToken delegates PEM parsing and raw key validation to OpenSSL. Signatures are used directly from OpenSSL: exactly 114 bytes, encoded as a canonical 152-character unpadded Base64URL segment. No DER conversion or external digest is applied.

```php
$keyPair = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED448]);
if ($keyPair === false) {
    throw new RuntimeException('The active OpenSSL provider cannot generate Ed448 keys.');
}

if (!openssl_pkey_export($keyPair, $privatePem)) {
    throw new RuntimeException('Unable to export the Ed448 private key.');
}
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Unable to export the Ed448 public key.');
}

file_put_contents(__DIR__ . '/keys/ed448.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/ed448.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'unused-for-ed448',
    algorithm: 'Ed448',
    pathPrivateKey: __DIR__ . '/keys/ed448.private.pem',
    pathPublicKey: __DIR__ . '/keys/ed448.public.pem',
);
$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

Rotate Ed448 keys with the dedicated `setEd448KeyPaths()` method and a configured `kid`:

```php
$jwt->setEd448KeyPaths(
    ['current' => __DIR__ . '/keys/ed448.private.pem'],
    ['current' => __DIR__ . '/keys/ed448.public.pem'],
);
$token = $jwt->createToken(['sub' => 'user-123'], 120, ['kid' => 'current']);
$valid = $jwt->validateToken($token);
```

Ed448 signatures are deterministic for identical signing input and key. They are not post-quantum signatures. RFC 8032 §7.4 vectors, including empty and non-empty messages, are covered by the tests; RFC 8037 and RFC 9864 define the JOSE usage and fully specified algorithm registration.

## ES384 usage

ES384 uses ECDSA on NIST P-384 (`secp384r1`) with SHA-384. It requires PEM-encoded EC keys on exactly that curve. Each JOSE signature is exactly 96 bytes: a 48-byte unsigned `R` followed by a 48-byte unsigned `S`; DER conversion is strict and validates both components against the P-384 subgroup order.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp384r1',
]);
if ($keyPair === false) {
    throw new RuntimeException('Unable to generate a P-384 key pair.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Unable to export the P-384 public key.');
}

file_put_contents(__DIR__ . '/keys/es384.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es384.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'unused-for-es384',
    algorithm: 'ES384',
    pathPrivateKey: __DIR__ . '/keys/es384.private.pem',
    pathPublicKey: __DIR__ . '/keys/es384.public.pem'
);

$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

Use `setEcKeyPaths()` for ES384 key rotation. ES384 accepts only `secp384r1`; use ES256K explicitly for `secp256k1`.

## ES512 usage

ES512 uses ECDSA on NIST P-521 (`secp521r1`) with SHA-512. It requires PEM-encoded EC keys on exactly that curve. Each JOSE signature is exactly 132 bytes: a 66-byte unsigned `R` followed by a 66-byte unsigned `S`; only 521 bits are meaningful, so the seven high bits of each component must be zero. DER conversion uses canonical short- and long-form lengths and validates both components against the P-521 subgroup order.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp521r1',
]);
if ($keyPair === false) {
    throw new RuntimeException('Unable to generate a P-521 key pair.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Unable to export the P-521 public key.');
}

file_put_contents(__DIR__ . '/keys/es512.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es512.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'unused-for-es512',
    algorithm: 'ES512',
    pathPrivateKey: __DIR__ . '/keys/es512.private.pem',
    pathPublicKey: __DIR__ . '/keys/es512.public.pem'
);

$token = $jwt->createToken(['sub' => 'user-123']);
$valid = $jwt->validateToken($token);
```

Use `setEcKeyPaths()` for ES512 key rotation. ES512 accepts only `secp521r1`; use ES256K explicitly for `secp256k1`. The RFC 7515 Appendix A.4 vector is covered by the test suite.

### RSA rotation workflow

1. Generate a new key pair and register it with `setRsaKeyPaths`.
2. Start signing new tokens with the fresh key and include its `kid`.
3. Keep the old key registered until its tokens expire.
4. Remove the old `kid` entry and (optionally) rotate the default `pathPublicKey` once telemetry shows zero usage.

 ```php
 $jwt->setRsaKeyPaths(
     ['k1' => __DIR__ . '/keys/private_v1.pem', 'k2' => __DIR__ . '/keys/private_v2.pem'],
     ['k1' => __DIR__ . '/keys/public_v1.pem', 'k2' => __DIR__ . '/keys/public_v2.pem']
 );

 $jwt->createToken($payload, 300, ['kid' => 'k2']);
 $jwt->validateToken($token);
 ```

## Revocation and `jti`

Every token receives a `jti` (JWT ID) when none is supplied. The `jti` must be a string between 16 and 128 characters for security reasons. Pair `jti` with a revocation store to explicitly invalidate tokens:

 ```php
 class InMemoryRevocationStore implements RevocationStoreInterface
 {
     public function __construct(private array $revoked) {}

     public function isRevoked(string $jti): bool
     {
         return in_array($jti, $this->revoked, true);
     }
 }

 $jwt = new JwToken($secret);
 $jwt->revocationStore = new InMemoryRevocationStore(['compromised-jti']);
 ```

### jti Validation Rules

- **Type**: Must be a string
- **Length**: Between 16 and 128 characters
- **Auto-generation**: If not provided, generates a 32-character base64url string
- **Security**: Short jti values are rejected to prevent brute-force attacks

Use a persistent store (Redis, database) in production. Always revoke a token immediately when you suspect credential theft.

Revocation is keyed only by the `jti` accepted by the configured `RevocationStoreInterface`; the interface does not include `iss`, so applications with multiple issuers must namespace `jti` values themselves. Revocation is not replay prevention. To require a valid 16-128 character `jti` whenever a store is configured, enable `$jwt->setRequireJtiForRevocation(true)`.

If the revocation backend throws, validation fails closed with the generic validation error. Existing consumers that do not enable mandatory `jti` validation retain the historical acceptance of tokens without `jti`.

## Security audit and compliance scope

A global defensive source audit was performed on `src/JwToken.php` on **2026-12-04**, covering RFC 7515 §4.1.11, strict Base64URL parsing, HMAC key sizes, RS* RSA modulus validation, ECDSA P-521 validation and RSA-PSS PS256/PS384/PS512 parameter isolation.

The audit verified and covered:

- rejection of unsupported or unrecognized `crit` parameters;
- isolation from embedded or remote key parameters (`jwk`, `jku`, `x5u`, `x5c`);
- canonical, unpadded Base64URL validation for header, payload and signature segments;
- rejection of `alg=none`, algorithm-family confusion and non-matching configured algorithms;
- constant-time HMAC comparison and strict RSA verification results;
- regression tests for the critical-header, non-canonical encoding and surrounding-whitespace cases.

This is a repository-level code audit, not an external certification or a guarantee that an application integrating the library is secure. Applications must still protect secrets, configure issuer/audience validation, enforce authorization and keep dependencies updated.

See [SECURITY_BEST_PRACTICES.md](SECURITY_BEST_PRACTICES.md), [SECURITY.md](SECURITY.md) and the test/quality commands below for the operational controls used by the project.

## Security best practices

- Keep secrets and RSA keys in your vault/secret manager rather than source control.
- Pair short-lived access tokens (5–15 minutes) with refresh tokens that you rotate securely.
- Explicitly set `expectedIssuer` and `expectedAudience` for every consumer.
- Favor `HS512` or `RS256`; fallback only when compatibility demands it.
- Monitor `jwt.validateToken()` failures to detect tampering or clock skew issues.
- Log and alert on revocation decisions tied to `jti`.
- See the [security policy](SECURITY.md) for the preferred way to report vulnerabilities and what branches remain supported.

### Built-in security protections

This library implements multiple layers of defense against common JWT attacks:

| Protection | Implementation | Prevents |
| --- | --- | --- |
| **Algorithm whitelist** | Only `HS256/384/512`, `RS256/384/512`, `PS256/PS384/PS512`, `ES256/ES256K/ES384/ES512`, `Ed25519`, `Ed448` and configured legacy `EdDSA` allowed | `alg=none` attacks |
| **Strict algorithm matching** | Header `alg` must match configured algorithm | Key confusion attacks (HMAC/RSA mix) |
| **Constant-time comparison** | `hash_equals()` for HMAC signatures | Timing attacks |
| **Token size limit** | Max 8,192 bytes | Denial of service |
| **Clock skew protection** | Configurable via `setClockSkew()` (max 60s) | Replay attacks with clock manipulation |
| **Token age validation** | Tokens with `iat` older than 10 years rejected | Long-lived token abuse |
| **Mandatory claims** | `iss`/`aud` required when configured | Insufficient validation bypass |
| **Base64url strict** | Proper padding and validation | Encoding manipulation |
| **Critical header rejection** | Rejects unsupported `crit` declarations | Unrecognized JOSE extension handling |
| **Configured key sources only** | Uses local configured keys and validated `kid` | `jwk`/`jku`/`x5u`/`x5c` key injection |

#### Configuring clock skew safely

```php
// Padrão é 10 segundos, máximo permitido é 60 segundos
$jwt->setClockSkew(30); // Recomendado para produção
```

#### Token age limits

Tokens with `iat` (issued-at) timestamps older than 10 years are automatically rejected to prevent abuse of long-lived tokens. This limit is enforced by the `MAX_TIMESTAMP_OFFSET` constant (315,360,000 seconds = 10 years).

```php
// Example: Creating a token with iat validation
$payload = [
    'sub' => 'user-123',
    'iat' => time(), // Validated during createToken()
    'exp' => time() + 900,
];

$token = $jwt->createToken($payload);
```

## Development and verification

The project requires PHP 8.4+ and provides Composer scripts for the complete verification workflow:

```bash
composer install
composer test              # PHPUnit without coverage
composer test-coverage     # PHPUnit plus HTML/text coverage
composer quality:stan      # PHPStan
composer quality:cs        # PHP CS Fixer check
composer quality:fix       # Apply CS Fixer changes
composer quality:mutation  # Infection mutation testing
composer quality            # Static analysis plus coding standards
```

The GitHub Actions workflows run dependency installation, static analysis, unit tests, coverage and dependency review on pull requests and pushes to the main branches.
 ```bash
 expose_php=0
 display_errors=0
 log_errors=1
 session.cookie_secure=1
 session.cookie_httponly=1
 open_basedir=/app:/tmp
 ```
# JwToken

 JwToken is a PHP library for creating, signing and validating JSON Web Tokens (JWT) with support for:

 - HMAC (HS256, HS384, HS512)
 - RSA (RS256, RS384, RS512)
 - RSA-PSS (PS256/PS384/PS512 with fixed SHA/MGF1 and 32/48/64-byte salts)
 - ECDSA ES256/ES256K/ES384/ES512 (P-256/secp256k1/P-384/P-521 with SHA-256/SHA-256/SHA-384/SHA-512, PEM keys)
 - Ed25519 via native Sodium (raw 64-byte private and 32-byte public keys)
 - Ed448 via OpenSSL 3 with exact type validation, pure Ed448 and empty context
 - Legacy EdDSA through trusted explicit Ed25519 or Ed448 configuration; prefer fully specified identifiers for new applications (RFC 9864)
 - Temporal claims (`exp`, `nbf`, `iat`) and contextual claims (`iss`, `aud`)
 - `jti` (JWT ID) with optional integration for revocation

 > **Important:** this library is designed for production use. Make sure to read the “Security best practices” section before integrating.

 ## Installation

 Via Composer:

 ```bash
 composer require omegaalfa/jwtoken
```

## Quick start (HS256)

The most common setup is HS256 with a secret stored in an environment variable:

```php
use Omegaalfa\Jwtoken\JwToken;

$secret = getenv('JWT_SECRET');
if ($secret === false) {
    throw new RuntimeException('JWT_SECRET is not configured');
}

$jwt = new JwToken($secret, 'HS256');

$payload = [
    'sub' => 'user-123',
    'iss' => 'https://your-issuer.com',
    'aud' => 'your-api',
    'iat' => time(),
    'exp' => time() + 600, // 10 minutes
];

$token = $jwt->createToken($payload);

if ($jwt->validateToken($token)) {
    $decoded = $jwt->decodeToken($token);
    // use $decoded here
}
```

## Requirements

- PHP: **8.4+**
- Extension: **ext-openssl**
- PS256, PS384 and PS512 specifically require PHP **8.6+** with the six-parameter OpenSSL RSA-PSS API; other algorithms retain the PHP 8.4 baseline.

## Concepts and features

- **HMAC algorithms (HS256/384/512)** via `hash_hmac`, with internal mapping to `sha256`, `sha384`, `sha512`.
- **RSA (RS256/384/512)** via `openssl_sign` / `openssl_verify`, using PEM private/public key files.
- **Ed25519** via `sodium_crypto_sign_detached` / `sodium_crypto_sign_verify_detached`, using raw binary key files.
- **ES256** via `openssl_sign` / `openssl_verify`, with strict DER↔JOSE conversion and P-256 validation.
- **ES384** via `openssl_sign` / `openssl_verify`, with strict DER↔JOSE conversion, P-384 validation and 96-byte JOSE signatures.
- **ES512** via `openssl_sign` / `openssl_verify`, with strict DER↔JOSE conversion, P-521 validation and 132-byte JOSE signatures.
- **PS256** via native OpenSSL RSA-PSS with explicit SHA-256, MGF1-SHA-256 and 32-byte salt parameters.
- **PS384** via native OpenSSL RSA-PSS with explicit SHA-384, MGF1-SHA-384 and 48-byte salt parameters.
- **PS512** via native OpenSSL RSA-PSS with explicit SHA-512, MGF1-SHA-512 and 64-byte salt parameters.
- **Supported claims:**
    - `exp` – expiration time, validated automatically.
    - `nbf` – not-before, rejects tokens used before the configured time.
    - `iat` – issued-at, can be used with configurable clock skew.
    - `iss` – issuer, compared against `expectedIssuer`.
    - `aud` – audience, compared against `expectedAudience`.
    - `jti` – JWT ID, generated automatically if missing and used with `RevocationStoreInterface`.
- **Additional protections:**
    - Maximum token length limit.
    - Safe parsing (3 segments, strict Base64/JSON decoding).
    - Constant-time comparison for HMAC signatures via `hash_equals` (timing attack protection).

## Basic usage with HMAC (HS256)

```php
use Omegaalfa\Jwtoken\JwToken;

$secret = getenv('JWT_SECRET');
if ($secret === false) {
    throw new RuntimeException('JWT_SECRET is not configured');
}

$jwt = new JwToken($secret, 'HS256');

// Optional: validation policy
$jwt->expectedIssuer = 'https://your-issuer.com';
$jwt->expectedAudience = 'your-api';

$payload = [
    'sub' => 'user-123',
    'name' => 'John Doe',
    'email' => 'john.doe@example.com',
    'iss' => 'https://your-issuer.com',
    'aud' => 'your-api',
    'iat' => time(),
    'exp' => time() + 3600,
];

$token = $jwt->createToken($payload);

// Validation
if ($jwt->validateToken($token)) {
    $decoded = $jwt->decodeToken($token);
    print_r($decoded);
}
```

## HMAC key rotation with `setHmacKeys` and `kid`

To make HMAC key rotation easier, you can register multiple secrets and use the `kid` header:

```php
use Omegaalfa\Jwtoken\JwToken;

$fallbackSecret = getenv('JWT_SECRET'); // default secret

$jwt = new JwToken($fallbackSecret, 'HS256');

// Register multiple secrets identified by kid
$jwt->setHmacKeys([
    'v1' => random_bytes(32),
    'v2' => random_bytes(32),
]);

// When issuing new tokens, always use the kid of the current key
$payload = [
    'sub' => 'user-123',
    'iss' => 'https://your-issuer.com',
    'aud' => 'your-api',
];

$token = $jwt->createToken($payload, 60, ['kid' => 'v2']);

// On validation, the header is decoded, kid is read and the correct key is used automatically
$jwt->validateToken($token); // true if the signature is consistent
```

If the header does not contain `kid`, the library uses the constructor `secretKey`. If a `kid` is present but is not registered, validation is rejected rather than falling back.

## Usage with RS256 (public/private key)

```php
use Omegaalfa\Jwtoken\JwToken;

$jwt = new JwToken(
    secretKey: 'not used for RS256',
    algorithm: 'RS256',
    pathPrivateKey: __DIR__ . '/keys/private.pem',
    pathPublicKey: __DIR__ . '/keys/public.pem',
);

$payload = [
    'sub' => 'user-123',
    'iss' => 'https://your-issuer.com',
    'aud' => 'your-api',
];

$token = $jwt->createToken($payload);

if ($jwt->validateToken($token)) {
    $decoded = $jwt->decodeToken($token);
}
```

Make sure your RSA keys have at least 2048 bits and are stored outside the public document root (e.g. `storage/keys` or a secure volume mounted in your container).

### RSA key rotation with `setRsaKeyPaths` and `kid`

Just like with HMAC, you can register multiple RSA key pairs and select which one to use via `kid`:

```php
use Omegaalfa\Jwtoken\JwToken;

$jwt = new JwToken(
    secretKey: 'not used for RS256',
    algorithm: 'RS256',
    pathPrivateKey: __DIR__ . '/keys/private_default.pem',
    pathPublicKey: __DIR__ . '/keys/public_default.pem',
);

// Register specific paths for each kid
$jwt->setRsaKeyPaths(
    [
        'k1' => __DIR__ . '/keys/private_v1.pem',
        'k2' => __DIR__ . '/keys/private_v2.pem',
    ],
    [
        'k1' => __DIR__ . '/keys/public_v1.pem',
        'k2' => __DIR__ . '/keys/public_v2.pem',
    ],
);

$payload = [
    'sub' => 'user-123',
    'iss' => 'https://your-issuer.com',
    'aud' => 'your-api',
];

// Generate token signed with key pair v2
$token = $jwt->createToken($payload, 60, ['kid' => 'k2']);

// On validation, the header is read, kid is resolved and the correct public key is used
$jwt->validateToken($token); // true if the key pair and kid match
```

If the header does not contain `kid`, the library uses the default `pathPrivateKey`/`pathPublicKey`. If a `kid` is present but is not registered, validation is rejected rather than falling back.

#### Practical RSA rotation strategy

A common key rotation strategy:

1. **Introduce a new key**: generate a new key pair (`k2`) and configure it in `setRsaKeyPaths`, while keeping the old key (`k1`) for validation.
2. **Start signing with `k2`**: in all places that issue tokens, use `['kid' => 'k2']` in `createToken()`. Legacy tokens signed with `k1` remain valid because `k1` is still configured.
3. **Monitor `k1` usage**: use logs/telemetry to track when the volume of tokens using the old key becomes negligible.
4. **Decommission `k1`**: remove `k1` entries from `setRsaKeyPaths` (and/or update the default `pathPublicKey`) so that tokens signed with the old key are no longer accepted.

This flow allows for gradual rotation without locking out users, while keeping strict validation of `alg` and `kid`.

## Revocation and `jti`

All generated tokens receive a `jti` (unique JWT ID) when the payload does not provide one:

- If you configure `revocationStore` with an implementation of `RevocationStoreInterface`, you can revoke specific tokens.

Simple in-memory example (for tests only):

```php
use Omegaalfa\Jwtoken\RevocationStoreInterface;
use Omegaalfa\Jwtoken\JwToken;

class InMemoryRevocationStore implements RevocationStoreInterface
{
    public function __construct(private array $revoked = []) {}

    public function isRevoked(string $jti): bool
    {
        return in_array($jti, $this->revoked, true);
    }
}

$jwt = new JwToken('secret_key');
$jwt->revocationStore = new InMemoryRevocationStore(['compromised-jti']);
```

### ✅ Setter Methods (REQUIRED)
```php
// ✅ v3.0 (correct):
$jwt->expectedIssuer = 'https://auth.example.com';
$jwt->expectedAudience = 'example-api';
$jwt->setClockSkew(30); // max 60s (was 300s in v2.x)
```

### Other Breaking Changes

1. **Clock Skew Maximum**: Reduced from 300s to 60s
2. **jti Validation**: Must be 16-128 characters (was any length)
3. **kid Format**: Must match `/^[a-zA-Z0-9_-]{1,64}$/` (was any string)
4. **Timestamp Validation**: `iat`, `nbf`, `exp` now validated during `createToken()`
5. **Error Messages**: Now generic to prevent information disclosure

### Migration Checklist

- [ ] Replace all property assignments with setter methods
- [ ] Review clock skew values (max is now 60s)
- [ ] Validate kid format in existing tokens
- [ ] Ensure jti values are 16-128 characters
- [ ] Test temporal claims (iat, nbf, exp) are within 10-year limit
- [ ] Update error handling for generic validation messages


## Recommended environment configuration (`php.ini`)

```bash
expose_php=0
display_errors=0
log_errors=1
session.cookie_secure=1
session.cookie_httponly=1
open_basedir=/app:/tmp
```
