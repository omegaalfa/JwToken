<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Keys\PublicKeyRepository;

use function openssl_sign;
use function openssl_verify;

/** @internal RSA-PSS strategy with JOSE-mandated digest, MGF1 and salt length. */
final class RsaPssStrategy implements SignatureStrategy
{
    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string
    {
        [$hash, $saltLength] = $this->parameters($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey || PublicKeyRepository::getRsaBits($key) === null) {
            throw new InvalidArgumentException('Invalid token.');
        }

        if (!openssl_sign($data, $signature, $key, $hash, OPENSSL_PKCS1_PSS_PADDING, $saltLength)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $signature;
    }

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool
    {
        [$hash, $saltLength] = $this->parameters($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $bits = PublicKeyRepository::getRsaBits($key);
        if ($bits === null || strlen($signature) !== intdiv($bits + 7, 8)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $result = openssl_verify($data, $signature, $key, $hash, OPENSSL_PKCS1_PSS_PADDING, $saltLength);
        if ($result === false || $result === -1) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $result === 1;
    }

    /** @return array{0: int, 1: int} */
    private function parameters(AlgorithmDescriptor $algorithm): array
    {
        if ($algorithm->family !== AlgorithmFamily::RsaPss
            || $algorithm->opensslHash === null
            || $algorithm->rsaPssSaltLength === null
        ) {
            throw new InvalidArgumentException('RSA-PSS strategy received an incompatible algorithm descriptor.');
        }

        return [$algorithm->opensslHash, $algorithm->rsaPssSaltLength];
    }
}
