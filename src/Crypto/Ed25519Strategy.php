<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;

/** @internal Sodium Ed25519 strategy, including explicitly configured legacy EdDSA. */
final class Ed25519Strategy implements SignatureStrategy
{
    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string
    {
        $this->assertDescriptor($algorithm);
        if (!is_string($key)) {
            throw new InvalidArgumentException('Ed25519 strategy requires a raw Sodium key.');
        }
        if (strlen($key) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return sodium_crypto_sign_detached($data, $key);
    }

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool
    {
        $this->assertDescriptor($algorithm);
        if (!is_string($key)) {
            throw new InvalidArgumentException('Ed25519 strategy requires a raw Sodium key.');
        }
        if (strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES
            || $algorithm->signatureBytes === null
            || strlen($signature) !== $algorithm->signatureBytes
        ) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return sodium_crypto_sign_verify_detached($signature, $data, $key);
    }

    private function assertDescriptor(AlgorithmDescriptor $algorithm): void
    {
        if (!in_array($algorithm->family, [AlgorithmFamily::Ed25519, AlgorithmFamily::EdDsa], true)
            || $algorithm->backend !== 'sodium'
            || $algorithm->signatureBytes !== SODIUM_CRYPTO_SIGN_BYTES
            || ($algorithm->family === AlgorithmFamily::EdDsa && $algorithm->curve !== 'Ed25519')
        ) {
            throw new InvalidArgumentException('Ed25519 strategy received an incompatible algorithm descriptor.');
        }
    }
}
