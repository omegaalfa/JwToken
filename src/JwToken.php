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
     * @var array<string, int>
     */
    private const array RSA_ALGO_MAP = [
        'RS256' => OPENSSL_ALGO_SHA256,
        'RS384' => OPENSSL_ALGO_SHA384,
        'RS512' => OPENSSL_ALGO_SHA512,
    ];

    private const array ALLOWED_ALGORITHMS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512'];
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
     * @var OpenSSLAsymmetricKey|null
     */
    private ?OpenSSLAsymmetricKey $privateKey = null;
    /**
     * @var string Algorithm family (HMAC or RSA) - prevents key confusion attacks
     */
    private string $algorithmFamily;

    public function __construct(
        string $secretKey,
        string $algorithm = 'HS256',
        string $pathPrivateKey = '',
        string $pathPublicKey = '',
    ) {
        $this->algorithm = strtoupper($algorithm);

        // Determine algorithm family for key confusion protection
        if (in_array($this->algorithm, ['HS256', 'HS384', 'HS512'], true)) {
            $this->algorithmFamily = 'HMAC';

            // Prevent using RSA keys as HMAC secrets
            if (str_contains($secretKey, 'BEGIN PUBLIC KEY') ||
                str_contains($secretKey, 'BEGIN RSA PUBLIC KEY') ||
                str_contains($secretKey, 'BEGIN PRIVATE KEY')) {
                throw new InvalidArgumentException('Cannot use RSA/PEM key as HMAC secret.');
            }

            // Enforce minimum secret length for HMAC
            if (strlen($secretKey) < 32) {
                throw new InvalidArgumentException('HMAC secret must be at least 32 bytes long.');
            }
        } else {
            $this->algorithmFamily = 'RSA';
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
    }

    /**
     * @param array<string, string> $keys
     *
     * @return void
     */
    public function setHmacKeys(array $keys): void
    {
        $this->hmacKeys = $keys;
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
        if (isset(self::RSA_ALGO_MAP[$this->algorithm])) {
            $headerDecoded = json_decode($this->baseDecode($base64UrlHeader), true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($headerDecoded)) {
                throw new JsonException('Invalid JWT header.');
            }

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
            $headerDecoded = json_decode($this->baseDecode($base64UrlHeader), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }
        if (!is_array($headerDecoded)) {
            throw new JsonException('Invalid JWT header.');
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
    private function loadPrivateKeyForHeader(array $header): OpenSSLAsymmetricKey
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
            if ($privateKey === false) {
                // Generic error message to prevent information disclosure
                throw new JsonException('Authentication configuration error.');
            }

            return $privateKey;
        }

        // No kid specified - use default key
        if ($this->privateKey instanceof OpenSSLAsymmetricKey) {
            return $this->privateKey;
        }

        $privateKey = openssl_pkey_get_private($this->readFile($this->pathPrivateKey));
        if ($privateKey === false) {
            // Generic error message to prevent information disclosure
            throw new JsonException('Authentication configuration error.');
        }

        return $this->privateKey = $privateKey;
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

    /**
     * @return string
     */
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
            $headerDecoded = json_decode($this->baseDecode($base64UrlHeader), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }
        if (!is_array($headerDecoded)) {
            throw new JsonException('Invalid JWT header.');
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

        if ($this->algorithmFamily === 'HMAC' && !$isHeaderHmac) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($this->algorithmFamily === 'RSA' && !$isHeaderRsa) {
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

        if (isset(self::RSA_ALGO_MAP[$this->algorithm])) {
            $data = $base64UrlHeader . '.' . $base64UrlPayload;
            $publicKeyPath = $this->resolveRsaPublicKeyPath($headerDecoded);
            $publicKey = $this->readFile($publicKeyPath);
            $opensslAlgo = self::RSA_ALGO_MAP[$this->algorithm];

            // SECURITY FIX: Properly handle openssl_verify return values
            // Returns: 1 (valid), 0 (invalid), -1 (error)
            $verifyResult = openssl_verify($data, $signature, $publicKey, $opensslAlgo);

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
        if ($this->revocationStore !== null && isset($payload['jti']) && is_string($payload['jti']) && $this->revocationStore->isRevoked($payload['jti'])) {
            return false; // Fail fast for revoked tokens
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
