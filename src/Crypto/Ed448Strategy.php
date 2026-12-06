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

/** @internal OpenSSL pure Ed448 strategy, including explicitly configured legacy EdDSA. */
final class Ed448Strategy implements SignatureStrategy
{
    private const int SIGNATURE_BYTES = 114;

    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string
    {
        $this->assertDescriptor($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey || !PublicKeyRepository::supports($key, $algorithm, true)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        try {
            if (!@openssl_sign($data, $signature, $key, 0) || strlen($signature) !== self::SIGNATURE_BYTES) {
                throw new InvalidArgumentException('Invalid token.');
            }
        } catch (\Throwable $exception) {
            throw new InvalidArgumentException('Invalid token.', 0, $exception);
        }

        return $signature;
    }

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool
    {
        $this->assertDescriptor($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey
            || !PublicKeyRepository::supports($key, $algorithm, false)
            || strlen($signature) !== self::SIGNATURE_BYTES
        ) {
            throw new InvalidArgumentException('Invalid token.');
        }

        try {
            $result = @openssl_verify($data, $signature, $key, 0);
        } catch (\Throwable $exception) {
            throw new InvalidArgumentException('Invalid token.', 0, $exception);
        }

        if ($result === false || $result === -1) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $result === 1;
    }

    private function assertDescriptor(AlgorithmDescriptor $algorithm): void
    {
        if (($algorithm->family !== AlgorithmFamily::Ed448
                && !($algorithm->family === AlgorithmFamily::EdDsa && $algorithm->curve === 'Ed448'))
            || $algorithm->backend !== 'openssl'
            || $algorithm->signatureBytes !== self::SIGNATURE_BYTES
        ) {
            throw new InvalidArgumentException('Ed448 strategy received an incompatible algorithm descriptor.');
        }
    }
}
