<?php


declare(strict_types=1);

namespace Omegaalfa\Jwtoken;

use InvalidArgumentException;
use JsonException;
use OpenSSLAsymmetricKey;
use Random\RandomException;

use function openssl_sign;
use function openssl_verify;

class JwToken
{
    use StreamHelperJwToken;

    /**
     * @var array<string, string>
     */
    private const array HMAC_ALGO_MAP = [
        'HS256' => 'sha256',
        'HS384' => 'sha384',
        'HS512' => 'sha512',
    ];

    /**
     * RFC 7518 requires HMAC keys to be at least as large as the hash output.
     *
     * @var array<string, int>
     */
    private const array HMAC_MIN_KEY_BYTES = [
        'HS256' => 32,
        'HS384' => 48,
        'HS512' => 64,
    ];

    /**
     * @var array<string, int>
     */
    private const array RSA_ALGO_MAP = [
        'RS256' => OPENSSL_ALGO_SHA256,
        'RS384' => OPENSSL_ALGO_SHA384,
        'RS512' => OPENSSL_ALGO_SHA512,
    ];

    /**
     * @var array<string, array{hash: int, saltLength: int}>
     */
    private const array RSA_PSS_ALGO_MAP = [
        'PS256' => ['hash' => OPENSSL_ALGO_SHA256, 'saltLength' => 32],
        'PS384' => ['hash' => OPENSSL_ALGO_SHA384, 'saltLength' => 48],
        'PS512' => ['hash' => OPENSSL_ALGO_SHA512, 'saltLength' => 64],
    ];

    private const string ED25519_ALGORITHM = 'Ed25519';
    private const string ED448_ALGORITHM = 'Ed448';
    private const string EDDSA_ALGORITHM = 'EdDSA';
    private const string P256_ORDER_HEX = 'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551';
    private const string SECP256K1_ORDER_HEX = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141';
    private const string P384_ORDER_HEX = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973';
    private const string P521_ORDER_HEX = '01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409';
    /**
     * @var array<string, array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string}>
     */
    private const array EC_ALGO_MAP = [
        'ES256' => [
            'hash' => OPENSSL_ALGO_SHA256,
            'curve' => 'prime256v1',
            'componentBytes' => 32,
            'signatureBytes' => 64,
            'orderHex' => self::P256_ORDER_HEX,
        ],
        'ES256K' => [
            'hash' => OPENSSL_ALGO_SHA256,
            'curve' => 'secp256k1',
            'componentBytes' => 32,
            'signatureBytes' => 64,
            'orderHex' => self::SECP256K1_ORDER_HEX,
        ],
        'ES384' => [
            'hash' => OPENSSL_ALGO_SHA384,
            'curve' => 'secp384r1',
            'componentBytes' => 48,
            'signatureBytes' => 96,
            'orderHex' => self::P384_ORDER_HEX,
        ],
        'ES512' => [
            'hash' => OPENSSL_ALGO_SHA512,
            'curve' => 'secp521r1',
            'componentBytes' => 66,
            'signatureBytes' => 132,
            'orderHex' => self::P521_ORDER_HEX,
        ],
    ];
    private const int MIN_RSA_BITS = 2048;
    private const array ALLOWED_ALGORITHMS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES256K', 'ES384', 'ES512', 'Ed25519', 'Ed448', 'EdDSA'];
    private const int MAX_TOKEN_LENGTH = 8_192;
    /**
     * Maximum allowed timestamp value (10 years from now) to prevent integer overflow
     */
    private const int MAX_TIMESTAMP_OFFSET = 315360000; // 10 years in seconds
    /**
     * Pattern for valid kid values (alphanumeric, dash, underscore only)
     */
    private const string KID_PATTERN = '/^[a-zA-Z0-9_-]{1,64}$/';
    /**
     * Generic error message to prevent information disclosure
     */
    private const string GENERIC_VALIDATION_ERROR = 'Invalid token.';
    /**
     * @var string
     */
    public readonly string $secretKey;
    /**
     * @var string
     */
    public readonly string $algorithm;
    /**
     * @var string
     */
    public string $pathPrivateKey;
    /**
     * @var string
     */
    public string $pathPublicKey;
    /**
     * @var string|null
     */
    public ?string $expectedIssuer = null;
    /**
     * @var string|null
     */
    public ?string $expectedAudience = null;
    /**
     * @var string|null
     */
    public ?string $expectedSubject = null;
    /**
     * @var int Default clock skew reduced to 10s for better security
     */
    private int $clockSkew = 10;
    /**
     * @var int Maximum age for iat claim (1 year)
     */
    private int $maxTokenAge = 31536000;
    /**
     * @var RevocationStoreInterface|null
     */
    public ?RevocationStoreInterface $revocationStore = null;
    private bool $requireJtiForRevocation = false;
    /**
     * @var array<string, string>
     */
    private array $hmacKeys = [];
    /**
     * @var array<string, string>
     */
    private array $rsaPrivateKeyPaths = [];
    /**
     * @var array<string, string>
     */
    private array $rsaPublicKeyPaths = [];
    /**
     * @var array<string, string>
     */
    private array $ed25519PrivateKeyPaths = [];
    /**
     * @var array<string, string>
     */
    private array $ed25519PublicKeyPaths = [];
    /** @var array<string, string> */
    private array $ed448PrivateKeyPaths = [];
    /** @var array<string, string> */
    private array $ed448PublicKeyPaths = [];
    /**
     * @var array<string, string>
     */
    private array $ecPrivateKeyPaths = [];
    /**
     * @var array<string, string>
     */
    private array $ecPublicKeyPaths = [];
    /**
     * @var OpenSSLAsymmetricKey|null
     */
    private ?OpenSSLAsymmetricKey $privateKey = null;
    /**
     * @var OpenSSLAsymmetricKey|null
     */
    private ?OpenSSLAsymmetricKey $ecPrivateKey = null;
    private static ?bool $secp256k1Available = null;
    private ?OpenSSLAsymmetricKey $ed448PrivateKey = null;
    private static ?bool $ed448Available = null;
    /**
     * @var string Algorithm family - prevents key confusion attacks
     */
    private string $algorithmFamily;
    private ?string $edDsaCurve;

    public function __construct(
        string $secretKey,
        string $algorithm = 'HS256',
        string $pathPrivateKey = '',
        string $pathPublicKey = '',
        ?string $edDsaCurve = null,
    ) {
        $normalizedAlgorithm = strtoupper($algorithm);
        $this->algorithm = match ($normalizedAlgorithm) {
            'ED25519' => self::ED25519_ALGORITHM,
            'ED448' => self::ED448_ALGORITHM,
            'EDDSA' => self::EDDSA_ALGORITHM,
            default => $normalizedAlgorithm,
        };
        $this->edDsaCurve = $edDsaCurve;

        // Determine algorithm family for key confusion protection
        if (in_array($this->algorithm, ['HS256', 'HS384', 'HS512'], true)) {
            $this->algorithmFamily = 'HMAC';

            $this->validateHmacSecret($secretKey);
        } elseif (in_array($this->algorithm, ['RS256', 'RS384', 'RS512'], true)) {
            $this->algorithmFamily = 'RSA';
        } elseif (isset(self::RSA_PSS_ALGO_MAP[$this->algorithm])) {
            $this->algorithmFamily = 'RSA-PSS';
        } elseif (isset(self::EC_ALGO_MAP[$this->algorithm])) {
            $this->algorithmFamily = 'EC';
        } elseif ($this->algorithm === self::ED25519_ALGORITHM) {
            $this->algorithmFamily = self::ED25519_ALGORITHM;
        } elseif ($this->algorithm === self::ED448_ALGORITHM) {
            $this->algorithmFamily = self::ED448_ALGORITHM;
        } elseif ($this->algorithm === self::EDDSA_ALGORITHM) {
            $this->algorithmFamily = self::EDDSA_ALGORITHM;
        } else {
            $this->algorithmFamily = 'UNKNOWN';
        }

        $this->secretKey = $secretKey;
        $this->pathPrivateKey = $pathPrivateKey;
        $this->pathPublicKey = $pathPublicKey;

        $this->validateConfigStart();
    }

    /**
     * @return void
     */
    private function validateConfigStart(): void
    {
        // Explicit blacklist for 'none' algorithm
        $normalizedAlg = strtolower($this->algorithm);
        if ($normalizedAlg === 'none' || $normalizedAlg === '') {
            throw new InvalidArgumentException('Algorithm "none" is forbidden for security reasons.');
        }

        if (!in_array($this->algorithm, self::ALLOWED_ALGORITHMS, true)) {
            throw new InvalidArgumentException('Unsupported JWT algorithm.');
        }

        if (in_array($this->algorithm, ['RS256', 'RS384', 'RS512'], true)) {
            if (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey)) {
                throw new InvalidArgumentException('Invalid token configuration.');
            }
        }

        if ($this->algorithm === self::ED25519_ALGORITHM) {
            $this->assertEd25519Available();
            if (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey)) {
                throw new InvalidArgumentException('Invalid token configuration.');
            }
        }

        if ($this->algorithm === self::ED448_ALGORITHM) {
            $this->assertEd448Available();
            if (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey)) {
                throw new InvalidArgumentException('Invalid token configuration.');
            }
        }

        if ($this->algorithm === self::EDDSA_ALGORITHM) {
            if (!in_array($this->edDsaCurve, [self::ED25519_ALGORITHM, self::ED448_ALGORITHM], true)) {
                throw new InvalidArgumentException('EdDSA requires an explicit Ed25519 or Ed448 curve configuration.');
            }

            if ($this->edDsaCurve === self::ED25519_ALGORITHM) {
                $this->assertEd25519Available();
            } else {
                $this->assertEd448Available();
            }

            if (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey)) {
                throw new InvalidArgumentException('Invalid token configuration.');
            }
        }

        if (isset(self::EC_ALGO_MAP[$this->algorithm])) {
            if ($this->algorithm === 'ES256K') {
                $this->assertSecp256k1Available();
            }

            if (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey)) {
                throw new InvalidArgumentException('Invalid token configuration.');
            }
        }

        if (isset(self::RSA_PSS_ALGO_MAP[$this->algorithm])) {
            $this->assertRsaPssAvailable();
            if (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey)) {
                throw new InvalidArgumentException('Invalid token configuration.');
            }
        }
    }

    /**
     * @param array<string, string> $keys
     *
     * @return void
     */
    public function setHmacKeys(array $keys): void
    {
        foreach ($keys as $key) {
            if (!is_string($key)) {
                throw new InvalidArgumentException('HMAC key must be a string.');
            }
            $this->validateHmacSecret($key);
        }

        $this->hmacKeys = $keys;
    }

    private function validateHmacSecret(string $secret): void
    {
        if (
            str_contains($secret, 'BEGIN PUBLIC KEY')
            || str_contains($secret, 'BEGIN RSA PUBLIC KEY')
            || str_contains($secret, 'BEGIN PRIVATE KEY')
        ) {
            throw new InvalidArgumentException('Cannot use RSA/PEM key as HMAC secret.');
        }

        $minimum = self::HMAC_MIN_KEY_BYTES[$this->algorithm] ?? 32;
        if (strlen($secret) < $minimum) {
            throw new InvalidArgumentException("HMAC secret must be at least $minimum bytes long.");
        }
    }

    /**
     * @param array<string, string> $privateKeys
     * @param array<string, string> $publicKeys
     *
     * @return void
     */
    public function setRsaKeyPaths(array $privateKeys, array $publicKeys): void
    {
        $this->rsaPrivateKeyPaths = $privateKeys;
        $this->rsaPublicKeyPaths = $publicKeys;
    }

    /**
     * Configure raw Ed25519 key files for kid-based key selection.
     * Private keys must be 64-byte Sodium secret keys and public keys 32 bytes.
     *
     * @param array<string, string> $privateKeys
     * @param array<string, string> $publicKeys
     *
     * @return void
     */
    public function setEd25519KeyPaths(array $privateKeys, array $publicKeys): void
    {
        $this->ed25519PrivateKeyPaths = $privateKeys;
        $this->ed25519PublicKeyPaths = $publicKeys;
    }

    /**
     * Configure PEM Ed448 key files for kid-based key selection.
     *
     * @param array<string, string> $privateKeys
     * @param array<string, string> $publicKeys
     */
    public function setEd448KeyPaths(array $privateKeys, array $publicKeys): void
    {
        $this->ed448PrivateKeyPaths = $privateKeys;
        $this->ed448PublicKeyPaths = $publicKeys;
    }

    /**
     * Configure PEM EC P-256 key files for kid-based key selection.
     *
     * @param array<string, string> $privateKeys
     * @param array<string, string> $publicKeys
     *
     * @return void
     */
    public function setEcKeyPaths(array $privateKeys, array $publicKeys): void
    {
        $this->ecPrivateKeyPaths = $privateKeys;
        $this->ecPublicKeyPaths = $publicKeys;
    }

    /**
     * @param int $seconds Clock skew tolerance in seconds (max 300)
     * @return void
     */
    public function setClockSkew(int $seconds): void
    {
        if ($seconds < 0 || $seconds > 60) {
            throw new InvalidArgumentException('clockSkew must be between 0 and 60 seconds.');
        }
        $this->clockSkew = $seconds;
    }

    /**
     * @return int
     */
    public function getClockSkew(): int
    {
        return $this->clockSkew;
    }

    /**
     * @param int $seconds Maximum token age in seconds
     * @return void
     */
    public function setMaxTokenAge(int $seconds): void
    {
        if ($seconds < 60) {
            throw new InvalidArgumentException('maxTokenAge must be at least 60 seconds.');
        }
        $this->maxTokenAge = $seconds;
    }

    /**
     * Require a valid jti whenever a revocation store is configured.
     */
    public function setRequireJtiForRevocation(bool $required): void
    {
        $this->requireJtiForRevocation = $required;
    }

    /**
     * @param string $claim
     * @param int $timestamp
     * @return void
     */
    private function validateTimestamp(string $claim, int $timestamp): void
    {
        $now = time();

        if ($timestamp > $now + self::MAX_TIMESTAMP_OFFSET) {
            throw new InvalidArgumentException("$claim timestamp is too far in the future.");
        }

        if ($timestamp < 946684800) { // 2000-01-01 00:00:00 UTC
            throw new InvalidArgumentException("$claim timestamp is invalid.");
        }
    }

    /**
     * @param array<string, mixed> $payloadArray
     * @param string $claim
     * @param int|null $defaultValue
     * @return void
     */
    private function ensureTimestampClaim(array &$payloadArray, string $claim, ?int $defaultValue): void
    {
        if (!isset($payloadArray[$claim])) {
            if ($defaultValue !== null) {
                $payloadArray[$claim] = $defaultValue;
            } else {
                return; // Optional claim, not set
            }
        }

        if (!is_int($payloadArray[$claim])) {
            throw new InvalidArgumentException("$claim claim must be an integer timestamp.");
        }

        $this->validateTimestamp($claim, $payloadArray[$claim]);
    }

    /**
     * @param mixed $payload
     * @param int $minutes
     * @param array<string, string> $options
     * @return string
     * @throws JsonException
     * @throws RandomException
     */
    public function createToken(mixed $payload, int $minutes = 120, array $options = []): string
    {
        // SECURITY: Validate expiration time bounds (max 10 years)
        $maxMinutes = self::MAX_TIMESTAMP_OFFSET / 60;
        if ($minutes < 1 || $minutes > $maxMinutes) {
            throw new InvalidArgumentException("Token expiration must be between 1 and $maxMinutes minutes.");
        }

        $payloadArray = $this->normalizePayload($payload);

        // SECURITY: Validate or set timestamp claims with bounds checking
        $this->ensureTimestampClaim($payloadArray, 'exp', time() + (60 * $minutes));
        $this->ensureTimestampClaim($payloadArray, 'iat', time());
        $this->ensureTimestampClaim($payloadArray, 'nbf', null); // Optional

        // SECURITY: Warn if nbf > iat (token created but not valid yet)
        $payloadArray = $this->getPayloadArray($payloadArray);

        // SECURITY: Validate or generate jti
        $payloadArray['jti'] ??= bin2hex(random_bytes(16));

        if (!is_string($payloadArray['jti']) || strlen($payloadArray['jti']) < 16 || strlen($payloadArray['jti']) > 128) {
            throw new InvalidArgumentException('jti must be a string between 16 and 128 characters.');
        }

        $header = [
            'alg' => $this->algorithm,
            'typ' => 'JWT',
        ];

        // SECURITY: Validate kid format and existence before adding to header
        if (isset($options['kid'])) {
            $kid = $options['kid'];

            if (!preg_match(self::KID_PATTERN, $kid)) {
                throw new InvalidArgumentException('Invalid kid format. Only alphanumeric, dash, and underscore allowed (max 64 chars).');
            }

            if ($this->algorithmFamily === 'HMAC' && !isset($this->hmacKeys[$kid])) {
                throw new InvalidArgumentException('Unknown kid for HMAC algorithm.');
            }

            if ($this->algorithmFamily === 'RSA' && !isset($this->rsaPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for RSA algorithm.');
            }

            if ($this->algorithmFamily === 'RSA-PSS' && !isset($this->rsaPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for RSA-PSS algorithm.');
            }

            if ($this->algorithmFamily === self::ED25519_ALGORITHM && !isset($this->ed25519PrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for Ed25519 algorithm.');
            }

            if ($this->algorithmFamily === self::ED448_ALGORITHM && !isset($this->ed448PrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for Ed448 algorithm.');
            }

            if ($this->algorithmFamily === self::EDDSA_ALGORITHM) {
                $privateKeyPaths = $this->edDsaCurve === self::ED25519_ALGORITHM
                    ? $this->ed25519PrivateKeyPaths
                    : $this->ed448PrivateKeyPaths;
                if (!isset($privateKeyPaths[$kid])) {
                    throw new InvalidArgumentException('Unknown kid for EdDSA algorithm.');
                }
            }

            if ($this->algorithmFamily === 'EC' && !isset($this->ecPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for EC algorithm.');
            }

            $header['kid'] = $kid;
        }

        $base64UrlHeader = $this->baseEncode(json_encode($header, JSON_THROW_ON_ERROR));
        $base64UrlPayload = $this->baseEncode(json_encode($payloadArray, JSON_THROW_ON_ERROR));

        $signature = $this->generateSignature($base64UrlHeader, $base64UrlPayload);
        $base64UrlSignature = $this->baseEncode($signature);

        return $base64UrlHeader . '.' . $base64UrlPayload . '.' . $base64UrlSignature;
    }

    /**
     * @param mixed $payload
     * @return array<string, mixed>
     */
    private function normalizePayload(mixed $payload): array
    {
        $this->validatePayload($payload);

        $payloadArray = is_array($payload) ? $payload : (array)$payload;
        /** @var array<string, mixed> $normalized */
        $normalized = [];

        foreach ($payloadArray as $key => $value) {
            $key = (string)$key;
            if (!is_int($value) && in_array($key, ['exp', 'iat', 'nbf'], true)) {
                throw new InvalidArgumentException("Claim $key must be an integer timestamp.");
            }
            $normalized[$key] = $value;
        }

        /** @var array<string,mixed> $normalized */
        return $normalized;
    }

    /**
     * @param mixed $payload
     *
     * @throws InvalidArgumentException
     */
    private function validatePayload(mixed $payload): void
    {
        if (!is_array($payload) && !is_object($payload)) {
            throw new InvalidArgumentException('Payload must be an array or an object.');
        }
    }

    /**
     * @param string $data
     *
     * @return string
     */
    private function baseEncode(string $data): string
    {
        $base64 = base64_encode($data);
        $base64Url = strtr($base64, '+/', '-_');

        return rtrim($base64Url, '=');
    }

    /**
     * @param string $base64UrlHeader
     * @param string $base64UrlPayload
     *
     * @return string
     * @throws JsonException
     */
    public function generateSignature(string $base64UrlHeader, string $base64UrlPayload): string
    {
        if ($this->algorithm === self::ED448_ALGORITHM || ($this->algorithm === self::EDDSA_ALGORITHM && $this->edDsaCurve === self::ED448_ALGORITHM)) {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);

            /** @var array<string, mixed> $headerArray */
            $headerArray = $headerDecoded;
            $privateKey = $this->loadEd448PrivateKeyForHeader($headerArray);
            try {
                if (!@openssl_sign($base64UrlHeader . '.' . $base64UrlPayload, $signature, $privateKey, 0) || strlen($signature) !== 114) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }
            } catch (\Throwable $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            return $signature;
        }

        if ($this->algorithm === self::ED25519_ALGORITHM || ($this->algorithm === self::EDDSA_ALGORITHM && $this->edDsaCurve === self::ED25519_ALGORITHM)) {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);

            /** @var array<string, mixed> $headerArray */
            $headerArray = $headerDecoded;
            $privateKey = $this->loadEd25519PrivateKeyForHeader($headerArray);

            return sodium_crypto_sign_detached($base64UrlHeader . '.' . $base64UrlPayload, $privateKey);
        }

        if (isset(self::EC_ALGO_MAP[$this->algorithm])) {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);

            /** @var array<string, mixed> $headerArray */
            $headerArray = $headerDecoded;
            $privateKey = $this->loadEcPrivateKeyForHeader($headerArray);
            $ecParameters = $this->getEcParameters();
            $derSignature = '';

            if (!openssl_sign($base64UrlHeader . '.' . $base64UrlPayload, $derSignature, $privateKey, $ecParameters['hash'])) {
                throw new JsonException('Failed to generate token signature.');
            }

            return $this->derToJoseSignature($derSignature, $ecParameters);
        }

        if (isset(self::RSA_PSS_ALGO_MAP[$this->algorithm])) {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);

            /** @var array<string, mixed> $headerArray */
            $headerArray = $headerDecoded;
            $privateKey = $this->loadPrivateKeyForHeader($headerArray, true);
            return $this->signRsaPss($base64UrlHeader . '.' . $base64UrlPayload, $privateKey, $this->getRsaPssParameters());
        }

        if (isset(self::RSA_ALGO_MAP[$this->algorithm])) {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);

            /** @var array<string, mixed> $headerArray */
            $headerArray = $headerDecoded;
            $privateKey = $this->loadPrivateKeyForHeader($headerArray);
            $opensslAlgo = self::RSA_ALGO_MAP[$this->algorithm];

            if (!openssl_sign($base64UrlHeader . '.' . $base64UrlPayload, $signature, $privateKey, $opensslAlgo)) {
                throw new JsonException('Failed to generate token signature.');
            }

            return $signature;
        }

        try {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        /** @var array<string, mixed> $headerArray */
        $headerArray = $headerDecoded;
        $secret = $this->resolveSecretKey($headerArray);

        return hash_hmac($this->resolveHmacAlgorithm(), $base64UrlHeader . '.' . $base64UrlPayload, $secret, true);
    }

    /**
     * @param array<string, mixed> $header
     *
     * @return OpenSSLAsymmetricKey
     * @throws JsonException
     */
    private function loadPrivateKeyForHeader(array $header, bool $requireRsaPssKey = false): OpenSSLAsymmetricKey
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            // SECURITY: Validate kid format to prevent path traversal
            if (!preg_match(self::KID_PATTERN, $kid)) {
                throw new JsonException('Authentication configuration error.');
            }

            if (!isset($this->rsaPrivateKeyPaths[$kid])) {
                throw new JsonException('Authentication configuration error.');
            }

            $pem = $this->readFile($this->rsaPrivateKeyPaths[$kid]);
            $privateKey = openssl_pkey_get_private($pem);
            if ($privateKey === false || $this->getRsaBits($privateKey) === null) {
                // Generic error message to prevent information disclosure
                throw new JsonException('Authentication configuration error.');
            }

            if ($requireRsaPssKey && !$this->getRsaPssBits($privateKey)) {
                throw new JsonException('Authentication configuration error.');
            }

            return $privateKey;
        }

        // No kid specified - use default key
        if ($this->privateKey instanceof OpenSSLAsymmetricKey) {
            if ($this->getRsaBits($this->privateKey) === null) {
                throw new JsonException('Authentication configuration error.');
            }

            if ($requireRsaPssKey && !$this->getRsaPssBits($this->privateKey)) {
                throw new JsonException('Authentication configuration error.');
            }

            return $this->privateKey;
        }

        $privateKey = openssl_pkey_get_private($this->readFile($this->pathPrivateKey));
        if ($privateKey === false || $this->getRsaBits($privateKey) === null) {
            // Generic error message to prevent information disclosure
            throw new JsonException('Authentication configuration error.');
        }

        if ($requireRsaPssKey && !$this->getRsaPssBits($privateKey)) {
            throw new JsonException('Authentication configuration error.');
        }

        return $this->privateKey = $privateKey;
    }

    /**
     * @param array<string, mixed> $header
     * @return string
     */
    private function loadEd25519PrivateKeyForHeader(array $header): string
    {
        $kid = $header['kid'] ?? null;
        $path = $this->pathPrivateKey;

        if (is_string($kid)) {
            if (!preg_match(self::KID_PATTERN, $kid) || !isset($this->ed25519PrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $path = $this->ed25519PrivateKeyPaths[$kid];
        }

        $privateKey = $this->readFile($path);
        if (strlen($privateKey) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $privateKey;
    }

    /**
     * @param array<string, mixed> $header
     */
    private function loadEd448PrivateKeyForHeader(array $header): OpenSSLAsymmetricKey
    {
        $kid = $header['kid'] ?? null;
        $path = $this->pathPrivateKey;

        if (is_string($kid)) {
            if (!preg_match(self::KID_PATTERN, $kid) || !isset($this->ed448PrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $path = $this->ed448PrivateKeyPaths[$kid];
        }

        if ($this->ed448PrivateKey instanceof OpenSSLAsymmetricKey && $kid === null) {
            return $this->ed448PrivateKey;
        }

        try {
            $privateKey = @openssl_pkey_get_private($this->readFile($path));
        } catch (\Throwable $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        if ($privateKey === false || !$this->isSupportedEd448Key($privateKey, true)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($kid === null) {
            $this->ed448PrivateKey = $privateKey;
        }

        return $privateKey;
    }

    /**
     * @param array<string, mixed> $header
     * @return OpenSSLAsymmetricKey
     */
    private function loadEcPrivateKeyForHeader(array $header): OpenSSLAsymmetricKey
    {
        $kid = $header['kid'] ?? null;
        $path = $this->pathPrivateKey;

        if (is_string($kid)) {
            if (!preg_match(self::KID_PATTERN, $kid) || !isset($this->ecPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $path = $this->ecPrivateKeyPaths[$kid];
        }

        if ($this->ecPrivateKey instanceof OpenSSLAsymmetricKey && $kid === null) {
            return $this->ecPrivateKey;
        }

        $privateKey = openssl_pkey_get_private($this->readFile($path));
        if ($privateKey === false || !$this->isSupportedEcKey($privateKey, true, $this->getEcParameters())) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($kid === null) {
            $this->ecPrivateKey = $privateKey;
        }

        return $privateKey;
    }

    /**
     * @param string $data
     * @return string
     */
    private function baseDecode(string $data): string
    {
        if ($data === '' || strlen($data) % 4 === 1) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if (!preg_match('/^[A-Za-z0-9_-]+$/', $data)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $base64 = strtr($data, '-_', '+/');

        // Correct padding calculation
        $padLength = (4 - (strlen($base64) % 4)) % 4;
        $base64Padded = $base64 . str_repeat('=', $padLength);

        $decoded = base64_decode($base64Padded, true);
        if ($decoded === false) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $canonical = rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=');
        if ($canonical !== $data) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $decoded;
    }

    /**
     * @return array<string, mixed>
     * @throws JsonException
     */
    private function decodeHeader(string $base64UrlHeader): array
    {
        $headerJson = $this->baseDecode($base64UrlHeader);
        $this->assertNoDuplicateJsonProperties($headerJson);

        $decoded = json_decode($headerJson, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new JsonException('Invalid JWT header.');
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * Scan JSON structure only to detect duplicate object names. Native
     * json_decode() remains responsible for semantic JSON validation.
     */
    private function assertNoDuplicateJsonProperties(string $json): void
    {
        $offset = 0;

        try {
            $this->scanJsonValue($json, $offset, 0);
            $this->skipJsonWhitespace($json, $offset);
            if ($offset !== strlen($json)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
        } catch (JsonException|InvalidArgumentException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }
    }

    private function scanJsonValue(string $json, int &$offset, int $depth): void
    {
        $this->skipJsonWhitespace($json, $offset);
        if ($depth > 512 || $offset >= strlen($json)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $character = $json[$offset];
        if ($character === '{') {
            $this->scanJsonObject($json, $offset, $depth + 1);
            return;
        }
        if ($character === '[') {
            $this->scanJsonArray($json, $offset, $depth + 1);
            return;
        }
        if ($character === '"') {
            $this->readJsonString($json, $offset);
            return;
        }

        $start = $offset;
        while ($offset < strlen($json) && !str_contains(",]} \t\r\n", $json[$offset])) {
            $offset++;
        }
        if ($offset === $start) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }

    private function scanJsonObject(string $json, int &$offset, int $depth): void
    {
        $offset++;
        $names = [];
        $this->skipJsonWhitespace($json, $offset);
        if (($json[$offset] ?? null) === '}') {
            $offset++;
            return;
        }

        while (true) {
            $this->skipJsonWhitespace($json, $offset);
            if (($json[$offset] ?? null) !== '"') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            $name = $this->readJsonString($json, $offset);
            if (array_key_exists($name, $names)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $names[$name] = true;

            $this->skipJsonWhitespace($json, $offset);
            if (($json[$offset] ?? null) !== ':') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $offset++;
            $this->scanJsonValue($json, $offset, $depth);
            $this->skipJsonWhitespace($json, $offset);

            $delimiter = $json[$offset] ?? null;
            if ($delimiter === '}') {
                $offset++;
                return;
            }
            if ($delimiter !== ',') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $offset++;
        }
    }

    private function scanJsonArray(string $json, int &$offset, int $depth): void
    {
        $offset++;
        $this->skipJsonWhitespace($json, $offset);
        if (($json[$offset] ?? null) === ']') {
            $offset++;
            return;
        }

        while (true) {
            $this->scanJsonValue($json, $offset, $depth);
            $this->skipJsonWhitespace($json, $offset);
            $delimiter = $json[$offset] ?? null;
            if ($delimiter === ']') {
                $offset++;
                return;
            }
            if ($delimiter !== ',') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $offset++;
        }
    }

    private function readJsonString(string $json, int &$offset): string
    {
        $start = $offset;
        $offset++;
        while ($offset < strlen($json)) {
            $character = $json[$offset++];
            if ($character === '"') {
                $literal = substr($json, $start, $offset - $start);
                $decoded = json_decode($literal, true, 1, JSON_THROW_ON_ERROR);
                if (!is_string($decoded)) {
                    throw new JsonException('Invalid JSON string.');
                }
                return $decoded;
            }
            if ($character === '\\') {
                if ($offset >= strlen($json)) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }
                if ($json[$offset] === 'u') {
                    $offset += 5;
                } else {
                    $offset++;
                }
                continue;
            }
            if (ord($character) < 0x20) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
        }

        throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
    }

    private function skipJsonWhitespace(string $json, int &$offset): void
    {
        while ($offset < strlen($json) && str_contains(" \t\r\n", $json[$offset])) {
            $offset++;
        }
    }

    /**
     * @param array<string, mixed> $header
     *
     * @return void
     */
    private function validateCriticalHeaders(array $header): void
    {
        if (!array_key_exists('crit', $header)) {
            return;
        }

        $crit = $header['crit'];
        if (!is_array($crit) || !array_is_list($crit) || $crit === []) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        /** @var array<string, bool> $seen */
        $seen = [];
        foreach ($crit as $name) {
            if (
                !is_string($name) ||
                $name === '' ||
                isset($seen[$name]) ||
                !array_key_exists($name, $header)
            ) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            $seen[$name] = true;

            // No critical extension parameters are supported by this library.
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }

    /**
     * @param array<string, mixed> $header
     *
     * @return string
     */
    private function resolveSecretKey(array $header): string
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            // SECURITY: Validate kid format to prevent path traversal and injection
            if (!preg_match(self::KID_PATTERN, $kid)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            if (isset($this->hmacKeys[$kid])) {
                return $this->hmacKeys[$kid];
            }

            // SECURITY: Fail if kid is specified but not found (don't fallback to default)
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $this->secretKey;
    }

    /**
     * @param array<string, mixed> $header
     *
     * @return string
     */
    private function resolveRsaPublicKeyPath(array $header): string
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            // SECURITY: Validate kid format to prevent path traversal
            if (!preg_match(self::KID_PATTERN, $kid)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            if (isset($this->rsaPublicKeyPaths[$kid])) {
                return $this->rsaPublicKeyPaths[$kid];
            }

            // SECURITY: Fail if kid is specified but not found
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $this->pathPublicKey;
    }

    private function getRsaPssBits(OpenSSLAsymmetricKey $key): ?int
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            return null;
        }

        $bits = $details['bits'] ?? null;
        if (!is_int($bits) || $bits < self::MIN_RSA_BITS) {
            return null;
        }

        return $bits;
    }

    private function getRsaBits(OpenSSLAsymmetricKey $key): ?int
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            return null;
        }

        $bits = $details['bits'] ?? null;
        if (!is_int($bits) || $bits < self::MIN_RSA_BITS) {
            return null;
        }

        return $bits;
    }

    /**
     * @param array<string, mixed> $header
     * @return string
     */
    private function resolveEd25519PublicKeyPath(array $header): string
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            if (!preg_match(self::KID_PATTERN, $kid) || !isset($this->ed25519PublicKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            return $this->ed25519PublicKeyPaths[$kid];
        }

        return $this->pathPublicKey;
    }

    /**
     * @param array<string, mixed> $header
     */
    private function resolveEd448PublicKeyPath(array $header): string
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            if (!preg_match(self::KID_PATTERN, $kid) || !isset($this->ed448PublicKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            return $this->ed448PublicKeyPaths[$kid];
        }

        return $this->pathPublicKey;
    }

    /**
     * @param array<string, mixed> $header
     * @return string
     */
    private function resolveEcPublicKeyPath(array $header): string
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            if (!preg_match(self::KID_PATTERN, $kid) || !isset($this->ecPublicKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            return $this->ecPublicKeyPaths[$kid];
        }

        return $this->pathPublicKey;
    }

    /**
     * @return array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string}
     */
    private function getEcParameters(): array
    {
        return self::EC_ALGO_MAP[$this->algorithm];
    }

    private function assertSecp256k1Available(): void
    {
        if (self::$secp256k1Available === null) {
            try {
                $curveNames = function_exists('openssl_get_curve_names') ? openssl_get_curve_names() : [];
                if (!in_array('secp256k1', $curveNames, true)) {
                    self::$secp256k1Available = false;
                } else {
                    $probeKey = @openssl_pkey_new([
                        'private_key_type' => OPENSSL_KEYTYPE_EC,
                        'curve_name' => 'secp256k1',
                    ]);
                    self::$secp256k1Available = $probeKey instanceof OpenSSLAsymmetricKey
                        && $this->isSupportedEcKey($probeKey, true, self::EC_ALGO_MAP['ES256K']);
                }
            } catch (\Throwable) {
                self::$secp256k1Available = false;
            }
        }

        if (!self::$secp256k1Available) {
            throw new InvalidArgumentException('ES256K requires an OpenSSL backend with secp256k1 support.');
        }
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    private function isSupportedEcKey(OpenSSLAsymmetricKey $key, bool $private, array $parameters): bool
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC) {
            return false;
        }

        $ecDetails = $details['ec'] ?? null;
        if (!is_array($ecDetails) || ($ecDetails['curve_name'] ?? null) !== $parameters['curve']) {
            return false;
        }

        if ($private) {
            return isset($ecDetails['d']) && is_string($ecDetails['d']) && strlen($ecDetails['d']) > 0 && strlen($ecDetails['d']) <= $parameters['componentBytes'];
        }

        return isset($ecDetails['x'], $ecDetails['y']) && is_string($ecDetails['x']) && is_string($ecDetails['y'])
            && strlen($ecDetails['x']) > 0 && strlen($ecDetails['x']) <= $parameters['componentBytes']
            && strlen($ecDetails['y']) > 0 && strlen($ecDetails['y']) <= $parameters['componentBytes'];
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    private function validateEcComponent(string $component, array $parameters): void
    {
        if (
            strlen($component) !== $parameters['componentBytes']
            || $component === str_repeat("\0", $parameters['componentBytes'])
            || strcmp(strtoupper(bin2hex($component)), $parameters['orderHex']) >= 0
        ) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string}|null $parameters
     */
    private function derToJoseSignature(string $der, ?array $parameters = null): string
    {
        $parameters ??= $this->getEcParameters();
        $length = strlen($der);
        $offset = 0;
        if ($length < 2 || ord($der[$offset++]) !== 0x30) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $sequenceLength = $this->readDerLength($der, $offset, $length);
        if ($sequenceLength !== $length - $offset) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $r = $this->readDerInteger($der, $offset, $length, $parameters);
        $s = $this->readDerInteger($der, $offset, $length, $parameters);
        if ($offset !== $length) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $r . $s;
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string}|null $parameters
     */
    private function joseToDerSignature(string $jose, ?array $parameters = null): string
    {
        $parameters ??= $this->getEcParameters();
        if (strlen($jose) !== $parameters['signatureBytes']) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $r = substr($jose, 0, $parameters['componentBytes']);
        $s = substr($jose, $parameters['componentBytes'], $parameters['componentBytes']);
        $this->validateEcComponent($r, $parameters);
        $this->validateEcComponent($s, $parameters);

        $r = ltrim($r, "\0");
        $s = ltrim($s, "\0");
        if ((ord($r[0]) & 0x80) !== 0) {
            $r = "\0" . $r;
        }
        if ((ord($s[0]) & 0x80) !== 0) {
            $s = "\0" . $s;
        }

        $body = "\x02" . $this->encodeDerLength(strlen($r)) . $r
            . "\x02" . $this->encodeDerLength(strlen($s)) . $s;

        return "\x30" . $this->encodeDerLength(strlen($body)) . $body;
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    private function readDerInteger(string $der, int &$offset, int $limit, array $parameters): string
    {
        if ($offset >= $limit || ord($der[$offset++]) !== 0x02) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $integerLength = $this->readDerLength($der, $offset, $limit);
        if ($integerLength < 1 || $integerLength > $parameters['componentBytes'] + 1 || $offset + $integerLength > $limit) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $integer = substr($der, $offset, $integerLength);
        $offset += $integerLength;
        $firstByte = ord($integer[0]);
        if ($firstByte === 0) {
            if ($integerLength === 1 || (ord($integer[1]) & 0x80) === 0) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $integer = substr($integer, 1);
        } elseif (($firstByte & 0x80) !== 0) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if (strlen($integer) > $parameters['componentBytes']) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $component = str_repeat("\0", $parameters['componentBytes'] - strlen($integer)) . $integer;
        $this->validateEcComponent($component, $parameters);

        return $component;
    }

    private function readDerLength(string $der, int &$offset, int $limit): int
    {
        if ($offset >= $limit) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $firstByte = ord($der[$offset++]);
        if ($firstByte < 0x80) {
            return $firstByte;
        }

        $octets = $firstByte & 0x7f;
        if ($octets === 0 || $octets > 4 || $offset + $octets > $limit || ord($der[$offset]) === 0) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $value = 0;
        for ($index = 0; $index < $octets; $index++) {
            $byte = ord($der[$offset++]);
            if ($value > intdiv(PHP_INT_MAX - $byte, 256)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $value = ($value * 256) + $byte;
        }

        if ($value < 0x80 || $value > $limit - $offset) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $value;
    }

    private function encodeDerLength(int $length): string
    {
        if ($length < 0) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = '';
        for ($remaining = $length; $remaining > 0; $remaining = intdiv($remaining, 256)) {
            $bytes = chr($remaining & 0xff) . $bytes;
        }

        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private function assertEd25519Available(): void
    {
        if (!function_exists('sodium_crypto_sign_detached') || !function_exists('sodium_crypto_sign_verify_detached')) {
            throw new InvalidArgumentException('Ed25519 requires ext-sodium.');
        }
    }

    private function assertEd448Available(): void
    {
        if (self::$ed448Available === null) {
            self::$ed448Available = false;

            if (
                extension_loaded('openssl')
                && function_exists('openssl_pkey_new')
                && function_exists('openssl_pkey_get_details')
                && function_exists('openssl_sign')
                && function_exists('openssl_verify')
                && defined('OPENSSL_KEYTYPE_ED448')
                && defined('OPENSSL_VERSION_NUMBER')
                && OPENSSL_VERSION_NUMBER >= 0x30000000
            ) {
                try {
                    $key = @openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
                    if ($key instanceof OpenSSLAsymmetricKey && $this->isSupportedEd448Key($key, true)) {
                        $details = openssl_pkey_get_details($key);
                        $publicKey = is_array($details) && is_string($details['key'] ?? null)
                            ? @openssl_pkey_get_public($details['key'])
                            : false;
                        $signature = '';
                        self::$ed448Available = $publicKey instanceof OpenSSLAsymmetricKey
                            && $this->isSupportedEd448Key($publicKey, false)
                            && @openssl_sign('', $signature, $key, 0)
                            && strlen($signature) === 114
                            && @openssl_verify('', $signature, $publicKey, 0) === 1;
                    }
                } catch (\Throwable) {
                    self::$ed448Available = false;
                }
            }
        }

        if (!self::$ed448Available) {
            throw new InvalidArgumentException('Ed448 requires ext-openssl with an active OpenSSL 3 provider that supports Ed448.');
        }
    }

    private function isSupportedEd448Key(OpenSSLAsymmetricKey $key, bool $private): bool
    {
        if (!defined('OPENSSL_KEYTYPE_ED448')) {
            return false;
        }

        $details = openssl_pkey_get_details($key);
        if (
            $details === false
            || ($details['type'] ?? null) !== constant('OPENSSL_KEYTYPE_ED448')
            || ($details['bits'] ?? null) !== 456
        ) {
            return false;
        }

        $ed448 = $details['ed448'] ?? null;
        if (!is_array($ed448) || !is_string($ed448['pub_key'] ?? null) || strlen($ed448['pub_key']) !== 57) {
            return false;
        }

        return !$private || (is_string($ed448['priv_key'] ?? null) && strlen($ed448['priv_key']) === 57);
    }

    private function assertRsaPssAvailable(): void
    {
        if (
            PHP_VERSION_ID < 80600
            || !function_exists('openssl_sign')
            || !function_exists('openssl_verify')
            || !defined('OPENSSL_PKCS1_PSS_PADDING')
            || (new \ReflectionFunction('openssl_sign'))->getNumberOfParameters() < 6
            || (new \ReflectionFunction('openssl_verify'))->getNumberOfParameters() < 6
        ) {
            throw new InvalidArgumentException('RSA-PSS requires PHP 8.6 with explicit salt-length support.');
        }
    }

    /**
     * @param array{hash: int, saltLength: int} $parameters
     */
    private function signRsaPss(string $data, OpenSSLAsymmetricKey $privateKey, array $parameters): string
    {
        $signature = '';
        $arguments = [
            $data,
            &$signature,
            $privateKey,
            $parameters['hash'],
            OPENSSL_PKCS1_PSS_PADDING,
            $parameters['saltLength'],
        ];

        if (\call_user_func_array('openssl_sign', $arguments) !== true) {
            throw new JsonException('Failed to generate token signature.');
        }

        return $signature;
    }

    /**
     * @return int|false
     */
    /**
     * @param array{hash: int, saltLength: int} $parameters
     */
    private function verifyRsaPss(string $data, string $signature, OpenSSLAsymmetricKey $publicKey, array $parameters): int|false
    {
        $arguments = [
            $data,
            $signature,
            $publicKey,
            $parameters['hash'],
            OPENSSL_PKCS1_PSS_PADDING,
            $parameters['saltLength'],
        ];
        $result = \call_user_func_array('openssl_verify', $arguments);
        if (!is_int($result) && $result !== false) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $result;
    }

    /**
     * @return string
     */
    /**
     * @return array{hash: int, saltLength: int}
     */
    private function getRsaPssParameters(): array
    {
        return self::RSA_PSS_ALGO_MAP[$this->algorithm];
    }

    private function resolveHmacAlgorithm(): string
    {
        return self::HMAC_ALGO_MAP[$this->algorithm] ?? 'sha256';
    }

    /**
     * @param string $token
     *
     * @return bool
     * @throws JsonException
     */
    public function validateToken(string $token): bool
    {
        if ($token === '' || $token !== trim($token)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if (strlen($token) > self::MAX_TOKEN_LENGTH) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        [$base64UrlHeader, $base64UrlPayload, $base64UrlSignature] = $parts;

        // SECURITY: Validate signature is not empty
        if (empty($base64UrlSignature)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        try {
            $headerDecoded = $this->decodeHeader($base64UrlHeader);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        $this->validateCriticalHeaders($headerDecoded);

        // SECURITY: Explicit validation against alg=none
        $headerAlg = $headerDecoded['alg'] ?? null;
        if (!is_string($headerAlg)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($headerAlg === '' || strtolower($headerAlg) === 'none') {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        // SECURITY: Validate algorithm family matches (prevent key confusion)
        $isHeaderHmac = isset(self::HMAC_ALGO_MAP[$headerAlg]);
        $isHeaderRsa = isset(self::RSA_ALGO_MAP[$headerAlg]);
        $isHeaderRsaPss = isset(self::RSA_PSS_ALGO_MAP[$headerAlg]);
        $isHeaderEc = isset(self::EC_ALGO_MAP[$headerAlg]);
        $isHeaderEd25519 = $headerAlg === self::ED25519_ALGORITHM;
        $isHeaderEd448 = $headerAlg === self::ED448_ALGORITHM;

        if ($this->algorithmFamily === 'HMAC' && !$isHeaderHmac) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithmFamily === 'RSA' && !$isHeaderRsa) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithmFamily === 'RSA-PSS' && !$isHeaderRsaPss) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithmFamily === 'EC' && !$isHeaderEc) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithmFamily === self::ED25519_ALGORITHM && !$isHeaderEd25519) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithmFamily === self::ED448_ALGORITHM && !$isHeaderEd448) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($headerAlg !== $this->algorithm) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        // SECURITY: Validate typ header to prevent token type confusion
        $typ = $headerDecoded['typ'] ?? null;
        if ($typ !== 'JWT') {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        try {
            $payload = $this->decodePayload($base64UrlPayload);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        $signature = $this->baseDecode($base64UrlSignature);

        // SECURITY: Validate decoded signature is not empty
        if (empty($signature)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithm === self::ED448_ALGORITHM || ($this->algorithm === self::EDDSA_ALGORITHM && $this->edDsaCurve === self::ED448_ALGORITHM)) {
            if (strlen($signature) !== 114) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            try {
                $publicKey = @openssl_pkey_get_public($this->readFile($this->resolveEd448PublicKeyPath($headerDecoded)));
                if ($publicKey === false || !$this->isSupportedEd448Key($publicKey, false)) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }

                $verifyResult = @openssl_verify(
                    $base64UrlHeader . '.' . $base64UrlPayload,
                    $signature,
                    $publicKey,
                    0,
                );
            } catch (\Throwable $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            if ($verifyResult === false || $verifyResult === -1) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            if ($verifyResult !== 1) {
                return false;
            }

            return $this->validatePayloadClaims($payload);
        }

        if ($this->algorithm === self::ED25519_ALGORITHM || ($this->algorithm === self::EDDSA_ALGORITHM && $this->edDsaCurve === self::ED25519_ALGORITHM)) {
            if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            try {
                $publicKey = $this->readFile($this->resolveEd25519PublicKeyPath($headerDecoded));
                if (strlen($publicKey) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }
            } catch (InvalidArgumentException $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            $verified = sodium_crypto_sign_verify_detached(
                $signature,
                $base64UrlHeader . '.' . $base64UrlPayload,
                $publicKey,
            );

            if (!$verified) {
                return false;
            }

            return $this->validatePayloadClaims($payload);
        }

        if (isset(self::RSA_PSS_ALGO_MAP[$this->algorithm])) {
            try {
                $publicKey = openssl_pkey_get_public($this->readFile($this->resolveRsaPublicKeyPath($headerDecoded)));
                $rsaBits = $publicKey === false ? null : $this->getRsaPssBits($publicKey);
                if ($publicKey === false || $rsaBits === null || strlen($signature) !== intdiv($rsaBits + 7, 8)) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }
            } catch (InvalidArgumentException $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            $verifyResult = $this->verifyRsaPss($base64UrlHeader . '.' . $base64UrlPayload, $signature, $publicKey, $this->getRsaPssParameters());

            if ($verifyResult === false || $verifyResult === -1) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            if ($verifyResult !== 1) {
                return false;
            }

            return $this->validatePayloadClaims($payload);
        }

        if (isset(self::EC_ALGO_MAP[$this->algorithm])) {
            $ecParameters = $this->getEcParameters();
            try {
                $publicKey = openssl_pkey_get_public($this->readFile($this->resolveEcPublicKeyPath($headerDecoded)));
                if ($publicKey === false || !$this->isSupportedEcKey($publicKey, false, $ecParameters)) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }

                $derSignature = $this->joseToDerSignature($signature, $ecParameters);
            } catch (InvalidArgumentException $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            $verifyResult = openssl_verify(
                $base64UrlHeader . '.' . $base64UrlPayload,
                $derSignature,
                $publicKey,
                $ecParameters['hash'],
            );

            if ($verifyResult === -1) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            if ($verifyResult !== 1) {
                return false;
            }

            return $this->validatePayloadClaims($payload);
        }

        if (isset(self::RSA_ALGO_MAP[$this->algorithm])) {
            try {
                $data = $base64UrlHeader . '.' . $base64UrlPayload;
                $publicKey = openssl_pkey_get_public($this->readFile($this->resolveRsaPublicKeyPath($headerDecoded)));
                $rsaBits = $publicKey === false ? null : $this->getRsaBits($publicKey);
                if ($publicKey === false || $rsaBits === null || strlen($signature) !== intdiv($rsaBits + 7, 8)) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }

                $opensslAlgo = self::RSA_ALGO_MAP[$this->algorithm];

                // SECURITY FIX: Properly handle openssl_verify return values
                // Returns: 1 (valid), 0 (invalid), -1 (error)
                $verifyResult = openssl_verify($data, $signature, $publicKey, $opensslAlgo);
            } catch (InvalidArgumentException $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            if ($verifyResult === -1) {
                // OpenSSL error - always reject
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            if ($verifyResult !== 1) {
                return false;
            }
        } else {
            try {
                $expectedSignature = $this->generateSignature($base64UrlHeader, $base64UrlPayload);
            } catch (JsonException $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }

            if (!hash_equals($expectedSignature, $signature)) {
                return false;
            }
        }

        return $this->validatePayloadClaims($payload);
    }

    /**
     * @param string $base64UrlPayload
     *
     * @return array<string, mixed>
     * @throws JsonException
     */
    private function decodePayload(string $base64UrlPayload): array
    {
        $payload = $this->baseDecode($base64UrlPayload);
        $this->assertNoDuplicateJsonProperties($payload);

        $decoded = json_decode($payload, true, 512, JSON_THROW_ON_ERROR);

        if (!is_array($decoded)) {
            throw new JsonException('Payload inválido.');
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * @param array<string, mixed> $payload
     *
     * @return bool
     */
    private function validatePayloadClaims(array $payload): bool
    {
        // SECURITY FIX: Check revocation FIRST to prevent race conditions
        if ($this->revocationStore !== null) {
            if ($this->requireJtiForRevocation && !$this->isValidJti($payload['jti'] ?? null)) {
                return false;
            }

            if (isset($payload['jti']) && is_string($payload['jti'])) {
                try {
                    if ($this->revocationStore->isRevoked($payload['jti'])) {
                        return false; // Fail fast for revoked tokens
                    }
                } catch (\Throwable $exception) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
                }
            }
        }

        $now = time();

        // SECURITY FIX: Validate exp with upper bound to prevent integer overflow
        if (array_key_exists('exp', $payload) && !is_int($payload['exp'])) {
            return false;
        }

        if (isset($payload['exp']) && is_int($payload['exp'])) {
            // Prevent integer overflow: reject timestamps too far in the future
            if ($payload['exp'] > $now + self::MAX_TIMESTAMP_OFFSET) {
                return false;
            }

            if ($payload['exp'] < $now - $this->clockSkew) {
                return false;
            }
        }

        // SECURITY FIX: Validate nbf with upper bound
        if (array_key_exists('nbf', $payload) && !is_int($payload['nbf'])) {
            return false;
        }

        if (isset($payload['nbf']) && is_int($payload['nbf'])) {
            // Prevent integer overflow
            if ($payload['nbf'] > $now + self::MAX_TIMESTAMP_OFFSET) {
                return false;
            }

            if ($payload['nbf'] > $now + $this->clockSkew) {
                return false;
            }
        }

        // SECURITY FIX: Validate iat with bounds
        if (array_key_exists('iat', $payload) && !is_int($payload['iat'])) {
            return false;
        }

        if (isset($payload['iat']) && is_int($payload['iat'])) {
            // Reject tokens that are too old
            if ($payload['iat'] < $now - $this->maxTokenAge) {
                return false;
            }
            // Reject tokens issued in the future (with clock skew)
            if ($payload['iat'] > $now + $this->clockSkew) {
                return false;
            }
            // Prevent integer overflow: reject timestamps too far in the future
            if ($payload['iat'] > $now + self::MAX_TIMESTAMP_OFFSET) {
                return false;
            }
        }

        // iss
        if ($this->expectedIssuer !== null) {
            if (!isset($payload['iss']) || $payload['iss'] !== $this->expectedIssuer) {
                return false;
            }
        }

        if ($this->expectedSubject !== null) {
            if (!array_key_exists('sub', $payload) || !is_string($payload['sub']) || $payload['sub'] !== $this->expectedSubject) {
                return false;
            }
        }

        // aud
        if ($this->expectedAudience !== null) {
            if (!isset($payload['aud'])) {
                return false;
            }
            $aud = $payload['aud'];
            $audList = is_array($aud) ? $aud : [$aud];
            if (!in_array($this->expectedAudience, $audList, true)) {
                return false;
            }
        }

        // All validations passed
        return true;
    }

    private function isValidJti(mixed $jti): bool
    {
        return is_string($jti) && strlen($jti) >= 16 && strlen($jti) <= 128;
    }

    /**
     * @param string $token
     *
     * @return array<string, mixed>
     * @throws JsonException
     */
    public function decodeToken(string $token): array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new InvalidArgumentException('Token inválido ou malformatado.');
        }

        [, $base64UrlPayload,] = $parts;

        return $this->decodePayload($base64UrlPayload);
    }

    /**
     * @param array<string, mixed> $payloadArray
     * @return array<string, mixed>
     */
    private function getPayloadArray(array $payloadArray): array
    {
        if (isset($payloadArray['nbf'], $payloadArray['iat']) && $payloadArray['nbf'] > $payloadArray['iat']) {
            $delaySeconds = $payloadArray['nbf'] - $payloadArray['iat'];
            $delayHours = round($delaySeconds / 3600, 1);

            error_log(sprintf(
                '[JWT Info] Token created with deferred activation (nbf > iat by %s seconds / ~%s hours). ' .
                'Token will not be valid until nbf timestamp. This is a legitimate use case for scheduled access.',
                $delaySeconds,
                $delayHours
            ));
        }
        return $payloadArray;
    }
}
