<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Crypto\EcStrategy;
use Omegaalfa\Jwtoken\Crypto\SignatureStrategyFactory;
use PHPUnit\Framework\TestCase;

final class EcStrategyTest extends TestCase
{
    public function testFactorySelectsEcStrategyForAllConfiguredEcIdentifiers(): void
    {
        $strategy = new EcStrategy();
        foreach (['ES256', 'ES256K', 'ES384', 'ES512'] as $algorithm) {
            $descriptor = AlgorithmRegistry::resolve($algorithm);
            self::assertInstanceOf(EcStrategy::class, SignatureStrategyFactory::for($descriptor));
            self::assertSame([
                'hash' => $descriptor->opensslHash,
                'curve' => $descriptor->curve,
                'componentBytes' => $descriptor->componentBytes,
                'signatureBytes' => $descriptor->signatureBytes,
                'orderHex' => $descriptor->orderHex,
            ], $strategy->parameters($descriptor));
        }
    }

    public function testRejectsNonEcDescriptorsAndKeys(): void
    {
        $strategy = new EcStrategy();
        $hmac = AlgorithmRegistry::resolve('HS256');
        $ec = AlgorithmRegistry::resolve('ES256');
        try {
            $strategy->sign('input', 'not-an-ec-key', $hmac);
            self::fail('EC signing must reject a non-EC descriptor.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        foreach (['sign', 'verify'] as $operation) {
            try {
                if ($operation === 'sign') {
                    $strategy->sign('input', 'not-an-ec-key', $ec);
                } else {
                    $strategy->verify('input', str_repeat("\0", 64), 'not-an-ec-key', $ec);
                }
                self::fail('EC strategy must reject non-OpenSSL key material.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        $rsaKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $rsaKey);
        try {
            $strategy->sign('input', $rsaKey, $ec);
            self::fail('EC signing must reject an RSA key.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        $ecPrivateKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $ecPrivateKey);
        $details = openssl_pkey_get_details($ecPrivateKey);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);
        $ecPublicKey = openssl_pkey_get_public($details['key']);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $ecPublicKey);
        try {
            $strategy->sign('input', $ecPublicKey, $ec);
            self::fail('EC signing must reject a public-only key.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        $invalidDescriptors = [
            new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'wrong', opensslHash: OPENSSL_ALGO_SHA256, curve: 'prime256v1', componentBytes: 32, signatureBytes: 64, orderHex: str_repeat('F', 64)),
            new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'ec', curve: 'prime256v1', componentBytes: 32, signatureBytes: 64, orderHex: str_repeat('F', 64)),
            new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA256, componentBytes: 32, signatureBytes: 64, orderHex: str_repeat('F', 64)),
            new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA256, curve: 'prime256v1', signatureBytes: 64, orderHex: str_repeat('F', 64)),
            new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA256, curve: 'prime256v1', componentBytes: 32, orderHex: str_repeat('F', 64)),
            new AlgorithmDescriptor('ES256', AlgorithmFamily::Ec, 'ec', opensslHash: OPENSSL_ALGO_SHA256, curve: 'prime256v1', componentBytes: 32, signatureBytes: 64),
        ];
        foreach ($invalidDescriptors as $invalidDescriptor) {
            try {
                $strategy->parameters($invalidDescriptor);
                self::fail('Incomplete EC descriptor parameters were accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        try {
            $one = str_repeat("\0", 31) . "\x01";
            $strategy->verify('input', $one . $one, $rsaKey, $ec);
            self::fail('EC verification must reject an RSA key.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testDerParserRejectsTruncationTrailingDataAndOversizedIntegers(): void
    {
        $strategy = new EcStrategy();
        $parameters = $strategy->parameters(AlgorithmRegistry::resolve('ES256'));
        $curveOrder = hex2bin('FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551');
        self::assertIsString($curveOrder);
        $malformedDer = [
            "\x30\0",
            "\x30\x07\x02\x01\x01\x02\x01\x01\0",
            "\x30\x06\x03\x01\x01\x02\x01\x01",
            "\x30\x01\x02",
            "\x30\x23\x02\x21" . str_repeat("\x01", 33),
            "\x30\x81\0",
            "\x30\x26\x02\x21\0" . $curveOrder . "\x02\x01\x01",
        ];

        foreach ($malformedDer as $der) {
            try {
                $strategy->derToJoseSignature($der, $parameters);
                self::fail('Malformed or oversized DER signature was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }
    }
}
