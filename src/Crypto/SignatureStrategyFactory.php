<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use InvalidArgumentException;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;

/** @internal Creates the strategy for trusted configuration; token headers never select it. */
final class SignatureStrategyFactory
{
    public static function for(AlgorithmDescriptor $algorithm): SignatureStrategy
    {
        return match ($algorithm->family) {
            AlgorithmFamily::Hmac => new HmacStrategy(),
            AlgorithmFamily::Ed25519 => new Ed25519Strategy(),
            AlgorithmFamily::Ed448 => new Ed448Strategy(),
            AlgorithmFamily::EdDsa => match ($algorithm->curve) {
                'Ed25519' => new Ed25519Strategy(),
                'Ed448' => new Ed448Strategy(),
                default => throw new InvalidArgumentException('Unsupported EdDSA curve configuration.'),
            },
            AlgorithmFamily::Ec => new EcStrategy(),
            AlgorithmFamily::Rsa => new RsaStrategy(),
            AlgorithmFamily::RsaPss => new RsaPssStrategy(),
            AlgorithmFamily::Unknown => throw new InvalidArgumentException('Unsupported algorithm descriptor.'),
        };
    }
}
