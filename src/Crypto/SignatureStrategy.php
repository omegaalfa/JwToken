<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;

/** @internal Signing and verification operations for one configured crypto family. */
interface SignatureStrategy
{
    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string;

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool;
}
