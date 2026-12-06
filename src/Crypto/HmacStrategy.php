<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;

use function hash_equals;
use function hash_hmac;

/** @internal HMAC implementation for HS256, HS384 and HS512. */
final class HmacStrategy implements SignatureStrategy
{
    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string
    {
        if (!is_string($key)) {
            throw new InvalidArgumentException('HMAC strategy requires a string key.');
        }
        return hash_hmac($this->digest($algorithm), $data, $key, true);
    }

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool
    {
        if (!is_string($key)) {
            throw new InvalidArgumentException('HMAC strategy requires a string key.');
        }
        return hash_equals($this->sign($data, $key, $algorithm), $signature);
    }

    private function digest(AlgorithmDescriptor $algorithm): string
    {
        if ($algorithm->family !== AlgorithmFamily::Hmac || $algorithm->hmacAlgorithm === null) {
            throw new InvalidArgumentException('HMAC strategy received an incompatible algorithm descriptor.');
        }

        return $algorithm->hmacAlgorithm;
    }
}
