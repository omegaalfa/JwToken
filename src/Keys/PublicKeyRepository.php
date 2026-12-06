<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Keys;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Stream;

use function hash;
use function hash_equals;
use function openssl_pkey_get_details;
use function openssl_pkey_get_public;

/** @internal Per-token-instance repository for validated public OpenSSL keys. */
final class PublicKeyRepository
{
    private const int MAX_ENTRIES = 16;

    /** @var array<string, array{digest: string, key: OpenSSLAsymmetricKey}> */
    private array $cache = [];

    public function __construct(private readonly string $genericError)
    {
    }

    public function clear(): void
    {
        $this->cache = [];
    }

    public function count(): int
    {
        return count($this->cache);
    }

    public function get(string $path, AlgorithmDescriptor $descriptor): OpenSSLAsymmetricKey
    {
        try {
            $contents = $this->readPublicKeyFile($path);
        } catch (\Throwable $exception) {
            throw new InvalidArgumentException($this->genericError, 0, $exception);
        }

        $digest = hash('sha256', $contents, true);
        $cacheKey = $descriptor->identifier . "\0" . $descriptor->family->value . "\0"
            . ($descriptor->curve ?? '') . "\0" . $path;
        $cached = $this->cache[$cacheKey] ?? null;

        if ($cached !== null && hash_equals($cached['digest'], $digest)) {
            return $cached['key'];
        }

        if ($cached !== null) {
            unset($this->cache[$cacheKey]);
        }

        $publicKey = @openssl_pkey_get_public($contents);
        if (!$publicKey instanceof OpenSSLAsymmetricKey || !self::supports($publicKey, $descriptor, false)) {
            throw new InvalidArgumentException($this->genericError);
        }

        if (!array_key_exists($cacheKey, $this->cache) && count($this->cache) >= self::MAX_ENTRIES) {
            $oldest = array_key_first($this->cache);
            if ($oldest !== null) {
                unset($this->cache[$oldest]);
            }
        }

        $this->cache[$cacheKey] = ['digest' => $digest, 'key' => $publicKey];

        return $publicKey;
    }

    public static function getRsaBits(OpenSSLAsymmetricKey $key): ?int
    {
        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            return null;
        }

        $bits = $details['bits'] ?? null;
        if (!is_int($bits) || $bits < 2048) {
            return null;
        }

        return $bits;
    }

    public static function supports(OpenSSLAsymmetricKey $key, AlgorithmDescriptor $descriptor, bool $private): bool
    {
        return match ($descriptor->family) {
            AlgorithmFamily::Rsa, AlgorithmFamily::RsaPss => self::getRsaBits($key) !== null,
            AlgorithmFamily::Ed448 => self::supportsEd448($key, $private),
            AlgorithmFamily::EdDsa => $descriptor->curve === 'Ed448'
                && self::supportsEd448($key, $private),
            AlgorithmFamily::Ec => self::supportsEc($key, $descriptor, $private),
            default => false,
        };
    }

    private function readPublicKeyFile(string $path): string
    {
        if (!file_exists($path)) {
            throw new InvalidArgumentException('Public key file is unavailable.');
        }

        $stream = new Stream($path);

        return $stream->getContents();
    }

    private static function supportsEd448(OpenSSLAsymmetricKey $key, bool $private): bool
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

    private static function supportsEc(OpenSSLAsymmetricKey $key, AlgorithmDescriptor $descriptor, bool $private): bool
    {
        if ($descriptor->curve === null || $descriptor->componentBytes === null) {
            return false;
        }

        $details = openssl_pkey_get_details($key);
        if ($details === false || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC) {
            return false;
        }

        $ecDetails = $details['ec'] ?? null;
        if (!is_array($ecDetails) || ($ecDetails['curve_name'] ?? null) !== $descriptor->curve) {
            return false;
        }

        if ($private) {
            return isset($ecDetails['d']) && is_string($ecDetails['d'])
                && $ecDetails['d'] !== '' && strlen($ecDetails['d']) <= $descriptor->componentBytes;
        }

        return isset($ecDetails['x'], $ecDetails['y'])
            && is_string($ecDetails['x']) && is_string($ecDetails['y'])
            && $ecDetails['x'] !== '' && strlen($ecDetails['x']) <= $descriptor->componentBytes
            && $ecDetails['y'] !== '' && strlen($ecDetails['y']) <= $descriptor->componentBytes;
    }
}
