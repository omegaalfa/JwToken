<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\Ed448Strategy;
use PHPUnit\Framework\TestCase;

final class Ed448StrategyTest extends TestCase
{
    public function testRejectsIncompatibleDescriptorAndKeyTypes(): void
    {
        $strategy = new Ed448Strategy();
        $ed448 = AlgorithmRegistry::resolve('Ed448');
        $hmac = AlgorithmRegistry::resolve('HS256');

        try {
            $strategy->sign('data', 'not-an-openssl-key', $hmac);
            self::fail('Ed448 must reject an incompatible descriptor.');
        } catch (InvalidArgumentException $exception) {
            self::assertStringContainsString('incompatible algorithm descriptor', $exception->getMessage());
        }

        try {
            $strategy->sign('data', 'not-an-openssl-key', $ed448);
            self::fail('Ed448 signing must reject non-OpenSSL keys.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        try {
            $strategy->verify('data', str_repeat("\0", 114), 'not-an-openssl-key', $ed448);
            self::fail('Ed448 verification must reject non-OpenSSL keys.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testRejectsWrongOpenSslKeyTypeAndSignatureLength(): void
    {
        if (!defined('OPENSSL_KEYTYPE_ED448') || !defined('OPENSSL_KEYTYPE_RSA')) {
            self::markTestSkipped('OpenSSL Ed448 and RSA key types are required.');
        }

        $ed448Key = @openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
        $rsaKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        if (!$ed448Key instanceof OpenSSLAsymmetricKey || !$rsaKey instanceof OpenSSLAsymmetricKey) {
            self::markTestSkipped('The active OpenSSL provider cannot create the required keys.');
        }

        $strategy = new Ed448Strategy();
        $ed448 = AlgorithmRegistry::resolve('Ed448');
        try {
            $strategy->verify('data', str_repeat("\0", 114), $rsaKey, $ed448);
            self::fail('Ed448 verification must reject an RSA key.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        $details = openssl_pkey_get_details($ed448Key);
        self::assertIsArray($details);
        $publicKey = @openssl_pkey_get_public($details['key'] ?? '');
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $publicKey);
        try {
            $strategy->verify('data', str_repeat("\0", 113), $publicKey, $ed448);
            self::fail('Ed448 verification must reject non-114-byte signatures.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testFactorySelectsEd448StrategyOnlyForConfiguredEd448Curve(): void
    {
        self::assertInstanceOf(Ed448Strategy::class, \Omegaalfa\Jwtoken\Crypto\SignatureStrategyFactory::for(AlgorithmRegistry::resolve('Ed448')));
        self::assertInstanceOf(Ed448Strategy::class, \Omegaalfa\Jwtoken\Crypto\SignatureStrategyFactory::for(AlgorithmRegistry::resolve('EdDSA', 'Ed448')));
        self::assertNotInstanceOf(Ed448Strategy::class, \Omegaalfa\Jwtoken\Crypto\SignatureStrategyFactory::for(AlgorithmRegistry::resolve('EdDSA', 'Ed25519')));
    }

    public function testSignatureTamperingReturnsFalseWithoutChangingTheBackend(): void
    {
        if (!defined('OPENSSL_KEYTYPE_ED448')) {
            self::markTestSkipped('The OpenSSL Ed448 key type is unavailable.');
        }

        $privateKey = @openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
        if (!$privateKey instanceof OpenSSLAsymmetricKey) {
            self::markTestSkipped('The active OpenSSL provider cannot create Ed448 keys.');
        }

        $details = openssl_pkey_get_details($privateKey);
        self::assertIsArray($details);
        $publicKey = @openssl_pkey_get_public($details['key'] ?? '');
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $publicKey);

        $strategy = new Ed448Strategy();
        $descriptor = AlgorithmRegistry::resolve('Ed448');
        $signature = $strategy->sign('signed input', $privateKey, $descriptor);
        self::assertSame(114, strlen($signature));
        self::assertTrue($strategy->verify('signed input', $signature, $publicKey, $descriptor));

        $signature[0] = $signature[0] ^ "\x01";
        self::assertFalse($strategy->verify('signed input', $signature, $publicKey, $descriptor));
    }
}
