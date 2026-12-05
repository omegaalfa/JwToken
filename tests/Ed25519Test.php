<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;

final class Ed25519Test extends TestCase
{
    private string $privateKeyPath;
    private string $publicKeyPath;

    protected function setUp(): void
    {
        if (!extension_loaded('sodium')) {
            $this->markTestSkipped('ext-sodium is required for Ed25519 tests.');
        }

        $keyPair = sodium_crypto_sign_keypair();
        $this->privateKeyPath = $this->writeTemporaryKey(sodium_crypto_sign_secretkey($keyPair), 'ed25519_private_');
        $this->publicKeyPath = $this->writeTemporaryKey(sodium_crypto_sign_publickey($keyPair), 'ed25519_public_');
    }

    protected function tearDown(): void
    {
        foreach ([$this->privateKeyPath ?? null, $this->publicKeyPath ?? null] as $path) {
            if (is_string($path) && file_exists($path)) {
                unlink($path);
            }
        }
    }

    public function testEd25519SignsAndVerifiesWithNativeSodium(): void
    {
        $jwt = $this->newToken();

        $token = $jwt->createToken(['sub' => 'alice']);

        self::assertTrue($jwt->validateToken($token));
        self::assertSame('Ed25519', $jwt->algorithm);
    }

    public function testEd25519InteroperatesWithRfc8032TestVector(): void
    {
        $seed = hex2bin('9d61b19deffd5a60ba844af492ec2cc4' . '4449c5697b326919703bac031cae7f60');
        $expectedPublicKey = hex2bin('d75a980182b10ab7d54bfed3c964073a' . '0ee172f3daa62325af021a68f707511a');
        $expectedSignature = hex2bin('e5564300c360ac729086e2cc806e828a' . '84877f1eb8e5d974d873e06522490155' . '5fb8821590a33bacc61e39701cf9b46b' . 'd25bf5f0595bbe24655141438e7a100b');
        self::assertIsString($seed);
        self::assertIsString($expectedPublicKey);
        self::assertIsString($expectedSignature);

        $keyPair = sodium_crypto_sign_seed_keypair($seed);
        self::assertSame($expectedPublicKey, sodium_crypto_sign_publickey($keyPair));
        self::assertSame($expectedSignature, sodium_crypto_sign_detached('', sodium_crypto_sign_secretkey($keyPair)));
    }

    public function testEd25519RejectsPayloadTampering(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $payload = json_decode($this->decodeBase64Url($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payload['sub'] = 'attacker';
        $parts[1] = $this->encodeBase64Url(json_encode($payload, JSON_THROW_ON_ERROR));

        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testEd25519RejectsSignatureTampering(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $signature = $this->decodeBase64Url($parts[2]);
        $signature[0] = chr(ord($signature[0]) ^ 1);
        $parts[2] = $this->encodeBase64Url($signature);

        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testEd25519RejectsWrongSignatureSizeAndMalformedKeySizes(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $parts[2] = $this->encodeBase64Url(str_repeat('x', 63));

        try {
            $jwt->validateToken(implode('.', $parts));
            self::fail('Invalid signature size was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        file_put_contents($this->publicKeyPath, str_repeat('x', 31));
        $validToken = $this->newToken()->createToken(['sub' => 'alice']);
        try {
            $jwt->validateToken($validToken);
            self::fail('Invalid public key size was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        file_put_contents($this->privateKeyPath, str_repeat('x', 63));
        try {
            $this->newToken()->createToken(['sub' => 'alice']);
            self::fail('Invalid private key size was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testEd25519RejectsAlgorithmSubstitutionAndEdDsaAlias(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);

        foreach (['EdDSA', 'HS256', 'RS256'] as $algorithm) {
            $parts = explode('.', $token);
            $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
            $header['alg'] = $algorithm;
            $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

            self::expectException(InvalidArgumentException::class);
            self::expectExceptionMessage('Invalid token.');
            $jwt->validateToken(implode('.', $parts));
        }
    }

    public function testEd25519RejectsNonCanonicalBase64UrlAndEmbeddedKeyHeaders(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $last = substr($parts[1], -1);
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $index = strpos($alphabet, $last);
        self::assertIsInt($index);
        $nonCanonicalIndex = ($index & 0x30) | (($index + 1) & 0x0f);
        $parts[1] = substr($parts[1], 0, -1) . $alphabet[$nonCanonicalIndex];

        try {
            $jwt->validateToken(implode('.', $parts));
            self::fail('Non-canonical Base64URL was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['jwk'] = ['kty' => 'OKP', 'crv' => 'Ed25519', 'x' => 'attacker-controlled'];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testEd25519RejectsUnknownKidWithoutDefaultFallback(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = 'missing-key';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $jwt->validateToken(implode('.', $parts));
    }

    public function testConstructorRejectsUnsupportedAliasesAndMissingKeys(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new JwToken('unused', 'EdDSA', $this->privateKeyPath, $this->publicKeyPath);
    }

    public function testKidBasedEd25519KeySelectionWorks(): void
    {
        $jwt = $this->newToken();
        $jwt->setEd25519KeyPaths(['v1' => $this->privateKeyPath], ['v1' => $this->publicKeyPath]);

        $token = $jwt->createToken(['sub' => 'alice'], 60, ['kid' => 'v1']);

        self::assertTrue($jwt->validateToken($token));
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'Ed25519', $this->privateKeyPath, $this->publicKeyPath);
    }

    private function writeTemporaryKey(string $key, string $prefix): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        self::assertIsString($path);
        file_put_contents($path, $key);

        return $path;
    }

    private function encodeBase64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function decodeBase64Url(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        self::assertNotFalse($decoded);

        return $decoded;
    }
}
