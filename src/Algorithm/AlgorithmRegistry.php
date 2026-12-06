<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Algorithm;

use InvalidArgumentException;

/** @internal Trusted allow-list and factory for the supported JOSE identifiers. */
final class AlgorithmRegistry
{
    private const string ED25519 = 'Ed25519';
    private const string ED448 = 'Ed448';
    private const string EDDSA = 'EdDSA';

    /** @var array<string, AlgorithmDescriptor>|null */
    private static ?array $descriptors = null;

    public static function resolve(string $algorithm, ?string $edDsaCurve = null): AlgorithmDescriptor
    {
        $identifier = self::canonicalIdentifier($algorithm);
        $descriptor = self::descriptors()[$identifier] ?? null;

        if ($descriptor === null) {
            throw new InvalidArgumentException('Unsupported JWT algorithm.');
        }

        if ($identifier !== self::EDDSA) {
            return $descriptor;
        }

        if (!in_array($edDsaCurve, [self::ED25519, self::ED448], true)) {
            throw new InvalidArgumentException('EdDSA requires an explicit Ed25519 or Ed448 curve configuration.');
        }

        $curveDescriptor = self::descriptors()[$edDsaCurve];

        return new AlgorithmDescriptor(
            identifier: self::EDDSA,
            family: AlgorithmFamily::EdDsa,
            backend: $curveDescriptor->backend,
            hmacAlgorithm: null,
            hmacMinimumKeyBytes: null,
            opensslHash: $curveDescriptor->opensslHash,
            rsaPssSaltLength: null,
            curve: $edDsaCurve,
            componentBytes: $curveDescriptor->componentBytes,
            signatureBytes: $curveDescriptor->signatureBytes,
            orderHex: null,
        );
    }

    public static function familyOf(string $algorithm): ?AlgorithmFamily
    {
        $identifier = self::canonicalIdentifier($algorithm);

        return self::descriptors()[$identifier]->family ?? null;
    }

    private static function canonicalIdentifier(string $algorithm): string
    {
        return match (strtoupper($algorithm)) {
            'ED25519' => self::ED25519,
            'ED448' => self::ED448,
            'EDDSA' => self::EDDSA,
            default => strtoupper($algorithm),
        };
    }

    /** @return array<string, AlgorithmDescriptor> */
    private static function descriptors(): array
    {
        return self::$descriptors ??= [
            'HS256' => new AlgorithmDescriptor('HS256', AlgorithmFamily::Hmac, 'hmac', 'sha256', 32),
            'HS384' => new AlgorithmDescriptor('HS384', AlgorithmFamily::Hmac, 'hmac', 'sha384', 48),
            'HS512' => new AlgorithmDescriptor('HS512', AlgorithmFamily::Hmac, 'hmac', 'sha512', 64),
            'RS256' => new AlgorithmDescriptor('RS256', AlgorithmFamily::Rsa, 'rsa', opensslHash: OPENSSL_ALGO_SHA256),
            'RS384' => new AlgorithmDescriptor('RS384', AlgorithmFamily::Rsa, 'rsa', opensslHash: OPENSSL_ALGO_SHA384),
            'RS512' => new AlgorithmDescriptor('RS512', AlgorithmFamily::Rsa, 'rsa', opensslHash: OPENSSL_ALGO_SHA512),
            'PS256' => new AlgorithmDescriptor('PS256', AlgorithmFamily::RsaPss, 'rsa-pss', opensslHash: OPENSSL_ALGO_SHA256, rsaPssSaltLength: 32),
            'PS384' => new AlgorithmDescriptor('PS384', AlgorithmFamily::RsaPss, 'rsa-pss', opensslHash: OPENSSL_ALGO_SHA384, rsaPssSaltLength: 48),
            'PS512' => new AlgorithmDescriptor('PS512', AlgorithmFamily::RsaPss, 'rsa-pss', opensslHash: OPENSSL_ALGO_SHA512, rsaPssSaltLength: 64),
            'ES256' => new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA256, curve: 'prime256v1', componentBytes: 32, signatureBytes: 64, orderHex: 'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551'),
            'ES256K' => new AlgorithmDescriptor('ES256K', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA256, curve: 'secp256k1', componentBytes: 32, signatureBytes: 64, orderHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141'),
            'ES384' => new AlgorithmDescriptor('ES384', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA384, curve: 'secp384r1', componentBytes: 48, signatureBytes: 96, orderHex: 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973'),
            'ES512' => new AlgorithmDescriptor('ES512', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA512, curve: 'secp521r1', componentBytes: 66, signatureBytes: 132, orderHex: '01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409'),
            self::ED25519 => new AlgorithmDescriptor(self::ED25519, AlgorithmFamily::Ed25519, 'sodium', signatureBytes: self::sodiumSignatureBytes()),
            self::ED448 => new AlgorithmDescriptor(self::ED448, AlgorithmFamily::Ed448, 'openssl', signatureBytes: 114),
            self::EDDSA => new AlgorithmDescriptor(self::EDDSA, AlgorithmFamily::EdDsa, 'configured'),
        ];
    }

    private static function sodiumSignatureBytes(): ?int
    {
        return defined('SODIUM_CRYPTO_SIGN_BYTES')
            ? (int) constant('SODIUM_CRYPTO_SIGN_BYTES')
            : null;
    }
}
