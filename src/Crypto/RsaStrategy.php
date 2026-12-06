<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Keys\PublicKeyRepository;

use function hash_equals;
use function openssl_sign;
use function openssl_verify;

/** @internal RSA PKCS#1 v1.5 strategy for RS256/RS384/RS512. */
final class RsaStrategy implements SignatureStrategy
{
    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string
    {
        $hash = $this->hash($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey || PublicKeyRepository::getRsaBits($key) === null) {
            throw new InvalidArgumentException('Invalid token.');
        }

        if (!openssl_sign($data, $signature, $key, $hash)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $signature;
    }

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool
    {
        $hash = $this->hash($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $bits = PublicKeyRepository::getRsaBits($key);
        if ($bits === null || strlen($signature) !== intdiv($bits + 7, 8)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $result = openssl_verify($data, $signature, $key, $hash);
        if ($result === false || $result === -1) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $result === 1;
    }

    private function hash(AlgorithmDescriptor $algorithm): int
    {
        if ($algorithm->family !== AlgorithmFamily::Rsa || $algorithm->opensslHash === null) {
            throw new InvalidArgumentException('RSA strategy received an incompatible algorithm descriptor.');
        }

        return $algorithm->opensslHash;
    }
}
