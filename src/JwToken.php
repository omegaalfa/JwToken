<?php


declare(strict_types=1);

namespace Omegaalfa\Jwtoken;

use InvalidArgumentException;
use JsonException;
use OpenSSLAsymmetricKey;
use Random\RandomException;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\SignatureStrategy;
use Omegaalfa\Jwtoken\Crypto\SignatureStrategyFactory;
use Omegaalfa\Jwtoken\Keys\PublicKeyRepository;
use Omegaalfa\Jwtoken\Validation\ClaimsValidator;
use Omegaalfa\Jwtoken\Validation\HeaderValidator;
use Omegaalfa\Jwtoken\Validation\RevocationValidator;
use Omegaalfa\Jwtoken\Validation\TokenStructureValidator;
use Omegaalfa\Jwtoken\Validation\TokenValidationPipeline;

class JwToken
{
    use StreamHelperJwToken;

    private const string ED25519_ALGORITHM = 'Ed25519';
    private const string ED448_ALGORITHM = 'Ed448';
    /**
     * Maximum allowed timestamp value (10 years from now) to prevent integer overflow
     */
    private const int MAX_TIMESTAMP_OFFSET = 315360000; // 10 years in seconds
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
    public private(set) string $pathPrivateKey;
    /**
     * @var string
     */
    public private(set) string $pathPublicKey;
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
    private PublicKeyRepository $publicKeyRepository;
    private readonly SignatureStrategy $signatureStrategy;
    private readonly TokenStructureValidator $tokenStructureValidator;
    private readonly HeaderValidator $headerValidator;
    private readonly ClaimsValidator $claimsValidator;
    private readonly RevocationValidator $revocationValidator;
    private readonly TokenValidationPipeline $validationPipeline;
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
     * Algorithm family - prevents key confusion attacks.
     */
    private readonly AlgorithmDescriptor $algorithmDescriptor;

    public function __construct(
        string $secretKey,
        string $algorithm = 'HS256',
        string $pathPrivateKey = '',
        string $pathPublicKey = '',
        ?string $edDsaCurve = null,
    ) {
        if ($algorithm === '' || strtolower($algorithm) === 'none') {
            throw new InvalidArgumentException('Algorithm "none" is forbidden for security reasons.');
        }

        $this->algorithmDescriptor = AlgorithmRegistry::resolve($algorithm, $edDsaCurve);
        $this->algorithm = $this->algorithmDescriptor->identifier;

        $this->secretKey = $secretKey;
        $this->pathPrivateKey = $pathPrivateKey;
        $this->pathPublicKey = $pathPublicKey;
        $this->publicKeyRepository = new PublicKeyRepository(self::GENERIC_VALIDATION_ERROR);
        $this->signatureStrategy = SignatureStrategyFactory::for($this->algorithmDescriptor);
        $this->tokenStructureValidator = new TokenStructureValidator();
        $this->headerValidator = new HeaderValidator();
        $this->claimsValidator = new ClaimsValidator();
        $this->revocationValidator = new RevocationValidator();
        $this->validationPipeline = new TokenValidationPipeline(
            $this->tokenStructureValidator,
            $this->headerValidator,
            $this->revocationValidator,
            $this->claimsValidator,
            $this->signatureStrategy,
            $this->algorithmDescriptor,
            $this->algorithm,
        );

        $this->validateConfigStart();
    }

    public function __clone()
    {
        $this->publicKeyRepository = clone $this->publicKeyRepository;
    }

    /**
     * @return void
     */
    private function validateConfigStart(): void
    {
        if (strtolower($this->algorithm) === 'none' || $this->algorithm === '') {
            throw new InvalidArgumentException('Algorithm "none" is forbidden for security reasons.');
        }

        if ($this->algorithmDescriptor->family === AlgorithmFamily::Hmac) {
            $this->validateHmacSecret($this->secretKey);
        }

        if ($this->algorithmDescriptor->family === AlgorithmFamily::Ed25519 || ($this->algorithmDescriptor->family === AlgorithmFamily::EdDsa && $this->algorithmDescriptor->curve === self::ED25519_ALGORITHM)) {
            $this->assertEd25519Available();
        }

        if ($this->algorithmDescriptor->family === AlgorithmFamily::Ed448 || ($this->algorithmDescriptor->family === AlgorithmFamily::EdDsa && $this->algorithmDescriptor->curve === self::ED448_ALGORITHM)) {
            $this->assertEd448Available();
        }

        if (($this->algorithmDescriptor->family === AlgorithmFamily::Ec) && $this->algorithm === 'ES256K') {
            $this->assertSecp256k1Available();
        }

        if ($this->algorithmDescriptor->family === AlgorithmFamily::RsaPss) {
            $this->assertRsaPssAvailable();
        }

        if ($this->algorithmDescriptor->backend !== 'hmac'
            && (!file_exists($this->pathPrivateKey) || !file_exists($this->pathPublicKey))) {
            throw new InvalidArgumentException('Invalid token configuration.');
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

        $minimum = $this->algorithmDescriptor->hmacMinimumKeyBytes ?? 32;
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
        $this->clearPublicKeyCache();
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
        $this->clearPublicKeyCache();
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
        $this->clearPublicKeyCache();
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
        $this->clearPublicKeyCache();
    }

    private function clearPublicKeyCache(): void
    {
        $this->publicKeyRepository->clear();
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

            try {
                $this->headerValidator->validateKidFormat($kid);
            } catch (InvalidArgumentException) {
                throw new InvalidArgumentException('Invalid kid format. Only alphanumeric, dash, and underscore allowed (max 64 chars).');
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::Hmac && !isset($this->hmacKeys[$kid])) {
                throw new InvalidArgumentException('Unknown kid for HMAC algorithm.');
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::Rsa && !isset($this->rsaPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for RSA algorithm.');
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::RsaPss && !isset($this->rsaPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for RSA-PSS algorithm.');
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::Ed25519 && !isset($this->ed25519PrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for Ed25519 algorithm.');
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::Ed448 && !isset($this->ed448PrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException('Unknown kid for Ed448 algorithm.');
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::EdDsa) {
                $privateKeyPaths = $this->algorithmDescriptor->curve === self::ED25519_ALGORITHM
                    ? $this->ed25519PrivateKeyPaths
                    : $this->ed448PrivateKeyPaths;
                if (!isset($privateKeyPaths[$kid])) {
                    throw new InvalidArgumentException('Unknown kid for EdDSA algorithm.');
                }
            }

            if ($this->algorithmDescriptor->family === AlgorithmFamily::Ec && !isset($this->ecPrivateKeyPaths[$kid])) {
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
        try {
            $header = $this->tokenStructureValidator->decodeHeader($base64UrlHeader);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        return $this->signatureStrategy->sign(
            $base64UrlHeader . '.' . $base64UrlPayload,
            $this->resolveSigningKey($header),
            $this->algorithmDescriptor,
        );
    }

    /** @param array<string, mixed> $header */
    private function resolveSigningKey(array $header): string|OpenSSLAsymmetricKey
    {
        return match ($this->algorithmDescriptor->family) {
            AlgorithmFamily::Hmac => $this->resolveSecretKey($header),
            AlgorithmFamily::Rsa => $this->loadPrivateKeyForHeader($header),
            AlgorithmFamily::RsaPss => $this->loadPrivateKeyForHeader($header, true),
            AlgorithmFamily::Ec => $this->loadEcPrivateKeyForHeader($header),
            AlgorithmFamily::Ed25519 => $this->loadEd25519PrivateKeyForHeader($header),
            AlgorithmFamily::Ed448 => $this->loadEd448PrivateKeyForHeader($header),
            AlgorithmFamily::EdDsa => match ($this->algorithmDescriptor->curve) {
                self::ED25519_ALGORITHM => $this->loadEd25519PrivateKeyForHeader($header),
                self::ED448_ALGORITHM => $this->loadEd448PrivateKeyForHeader($header),
                default => throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR),
            },
            AlgorithmFamily::Unknown => throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR),
        };
    }

    /** @param array<string, mixed> $header */
    private function resolveVerificationKey(array $header): string|OpenSSLAsymmetricKey
    {
        return match ($this->algorithmDescriptor->family) {
            AlgorithmFamily::Hmac => $this->resolveSecretKey($header),
            AlgorithmFamily::Rsa, AlgorithmFamily::RsaPss => $this->publicKeyRepository->get(
                $this->resolveRsaPublicKeyPath($header),
                $this->algorithmDescriptor,
            ),
            AlgorithmFamily::Ec => $this->publicKeyRepository->get(
                $this->resolveEcPublicKeyPath($header),
                $this->algorithmDescriptor,
            ),
            AlgorithmFamily::Ed25519 => $this->readFile($this->resolveEd25519PublicKeyPath($header)),
            AlgorithmFamily::Ed448 => $this->publicKeyRepository->get(
                $this->resolveEd448PublicKeyPath($header),
                $this->algorithmDescriptor,
            ),
            AlgorithmFamily::EdDsa => match ($this->algorithmDescriptor->curve) {
                self::ED25519_ALGORITHM => $this->readFile($this->resolveEd25519PublicKeyPath($header)),
                self::ED448_ALGORITHM => $this->publicKeyRepository->get(
                    $this->resolveEd448PublicKeyPath($header),
                    $this->algorithmDescriptor,
                ),
                default => throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR),
            },
            AlgorithmFamily::Unknown => throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR),
        };
    }

    /**
     * @param array<string, mixed> $header
     * @param bool $requireRsaPssKey
     * @return OpenSSLAsymmetricKey
     * @throws JsonException
     */
    private function loadPrivateKeyForHeader(array $header, bool $requireRsaPssKey = false): OpenSSLAsymmetricKey
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            // SECURITY: Validate kid format to prevent path traversal
            $this->headerValidator->validateKidFormat($kid);

            if (!isset($this->rsaPrivateKeyPaths[$kid])) {
                throw new JsonException('Authentication configuration error.');
            }

            $pem = $this->readFile($this->rsaPrivateKeyPaths[$kid]);
            $privateKey = openssl_pkey_get_private($pem);
            if ($privateKey === false || PublicKeyRepository::getRsaBits($privateKey) === null) {
                // Generic error message to prevent information disclosure
                throw new JsonException('Authentication configuration error.');
            }

            if ($requireRsaPssKey && !PublicKeyRepository::getRsaBits($privateKey)) {
                throw new JsonException('Authentication configuration error.');
            }

            return $privateKey;
        }

        // No kid specified - use default key
        if ($this->privateKey instanceof OpenSSLAsymmetricKey) {
            if (PublicKeyRepository::getRsaBits($this->privateKey) === null) {
                throw new JsonException('Authentication configuration error.');
            }

            if ($requireRsaPssKey && !PublicKeyRepository::getRsaBits($this->privateKey)) {
                throw new JsonException('Authentication configuration error.');
            }

            return $this->privateKey;
        }

        $privateKey = openssl_pkey_get_private($this->readFile($this->pathPrivateKey));
        if ($privateKey === false || PublicKeyRepository::getRsaBits($privateKey) === null) {
            // Generic error message to prevent information disclosure
            throw new JsonException('Authentication configuration error.');
        }

        if ($requireRsaPssKey && !PublicKeyRepository::getRsaBits($privateKey)) {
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
            $this->headerValidator->validateKidFormat($kid);
            if (!isset($this->ed25519PrivateKeyPaths[$kid])) {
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
            $this->headerValidator->validateKidFormat($kid);
            if (!isset($this->ed448PrivateKeyPaths[$kid])) {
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

        if ($privateKey === false || !PublicKeyRepository::supports($privateKey, $this->algorithmDescriptor, true)) {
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
            $this->headerValidator->validateKidFormat($kid);
            if (!isset($this->ecPrivateKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $path = $this->ecPrivateKeyPaths[$kid];
        }

        if ($this->ecPrivateKey instanceof OpenSSLAsymmetricKey && $kid === null) {
            return $this->ecPrivateKey;
        }

        $privateKey = openssl_pkey_get_private($this->readFile($path));
        if ($privateKey === false || !PublicKeyRepository::supports($privateKey, $this->algorithmDescriptor, true)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($kid === null) {
            $this->ecPrivateKey = $privateKey;
        }

        return $privateKey;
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
            $this->headerValidator->validateKidFormat($kid);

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
            $this->headerValidator->validateKidFormat($kid);

            if (isset($this->rsaPublicKeyPaths[$kid])) {
                return $this->rsaPublicKeyPaths[$kid];
            }

            // SECURITY: Fail if kid is specified but not found
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $this->pathPublicKey;
    }

    /**
     * @param array<string, mixed> $header
     * @return string
     */
    private function resolveEd25519PublicKeyPath(array $header): string
    {
        $kid = $header['kid'] ?? null;

        if (is_string($kid)) {
            $this->headerValidator->validateKidFormat($kid);
            if (!isset($this->ed25519PublicKeyPaths[$kid])) {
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
            $this->headerValidator->validateKidFormat($kid);
            if (!isset($this->ed448PublicKeyPaths[$kid])) {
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
            $this->headerValidator->validateKidFormat($kid);
            if (!isset($this->ecPublicKeyPaths[$kid])) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            return $this->ecPublicKeyPaths[$kid];
        }

        return $this->pathPublicKey;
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
                        && PublicKeyRepository::supports($probeKey, AlgorithmRegistry::resolve('ES256K'), true);
                }
            } catch (\Throwable) {
                self::$secp256k1Available = false;
            }
        }

        if (!self::$secp256k1Available) {
            throw new InvalidArgumentException('ES256K requires an OpenSSL backend with secp256k1 support.');
        }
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
                    if ($key instanceof OpenSSLAsymmetricKey && PublicKeyRepository::supports($key, AlgorithmRegistry::resolve('Ed448'), true)) {
                        $details = openssl_pkey_get_details($key);
                        $publicKey = is_array($details) && is_string($details['key'] ?? null)
                            ? @openssl_pkey_get_public($details['key'])
                            : false;
                        $signature = '';
                        self::$ed448Available = $publicKey instanceof OpenSSLAsymmetricKey
                            && PublicKeyRepository::supports($publicKey, AlgorithmRegistry::resolve('Ed448'), false)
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

    private function assertRsaPssAvailable(): void
    {
        if (
            PHP_VERSION_ID < 80600
            || !function_exists('openssl_sign')
            || !function_exists('openssl_verify')
            || !defined('OPENSSL_PKCS1_PSS_PADDING')
        ) {
            throw new InvalidArgumentException('RSA-PSS requires PHP 8.6 with explicit salt-length support.');
        }
    }

    /**
     * @param string $token
     *
     * @return bool
     * @throws JsonException
     * @throws \SodiumException
     */
    public function validateToken(string $token): bool
    {
        return $this->validationPipeline->validate(
            $token,
            $this->revocationStore,
            $this->requireJtiForRevocation,
            $this->clockSkew,
            $this->maxTokenAge,
            $this->expectedIssuer,
            $this->expectedSubject,
            $this->expectedAudience,
            fn (array $header): string|OpenSSLAsymmetricKey => $this->resolveVerificationKey($header),
        );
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

        return $this->tokenStructureValidator->decodePayload($base64UrlPayload);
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
