<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;

final class PublicKeyCacheTest extends TestCase
{
    private string $privatePath;
    private string $publicPath;

    /** @var list<string> */
    private array $temporaryFiles = [];

    protected function setUp(): void
    {
        [$this->privatePath, $this->publicPath] = $this->generateRsaKeyPair();
    }

    protected function tearDown(): void
    {
        foreach ($this->temporaryFiles as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    public function testPublicKeyIsCachedOnlyAfterValidation(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'cache']);

        self::assertTrue($jwt->validateToken($token));
        self::assertSame(1, $this->cacheEntryCount($jwt));
        self::assertTrue($jwt->validateToken($token));
        self::assertSame(1, $this->cacheEntryCount($jwt));
    }

    public function testContentRotationIsDetectedEvenWhenSizeAndTimestampRemainUnchanged(): void
    {
        [$private2, $public2] = $this->generateRsaKeyPair();
        $first = $this->newToken();
        $second = new JwToken('unused', 'RS256', $private2, $public2);
        $token1 = $first->createToken(['sub' => 'first']);
        $token2 = $second->createToken(['sub' => 'second']);
        $verifier = $this->newToken();

        self::assertTrue($verifier->validateToken($token1));
        $oldMtime = filemtime($this->publicPath);
        self::assertIsInt($oldMtime);
        self::assertSame(filesize($this->publicPath), filesize($public2));
        self::assertNotFalse(file_put_contents($this->publicPath, file_get_contents($public2)));
        self::assertTrue(touch($this->publicPath, $oldMtime));

        self::assertFalse($verifier->validateToken($token1));
        self::assertTrue($verifier->validateToken($token2));
        self::assertSame(1, $this->cacheEntryCount($verifier));
    }

    public function testMissingOrInvalidRotatedFileCannotReuseCachedKey(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'cache']);
        self::assertTrue($jwt->validateToken($token));

        unlink($this->publicPath);
        try {
            $jwt->validateToken($token);
            self::fail('A missing public key must be rejected.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        self::assertNotFalse(file_put_contents($this->publicPath, 'not a public key'));
        try {
            $jwt->validateToken($token);
            self::fail('An invalid public key must be rejected.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testKeyMapChangesInvalidateTheInstanceCache(): void
    {
        [$private2, $public2] = $this->generateRsaKeyPair();
        $jwt = $this->newToken();
        $jwt->setRsaKeyPaths(['v1' => $this->privatePath], ['v1' => $this->publicPath]);
        $token1 = $jwt->createToken(['sub' => 'first'], 120, ['kid' => 'v1']);

        self::assertTrue($jwt->validateToken($token1));
        self::assertSame(1, $this->cacheEntryCount($jwt));

        $jwt->setRsaKeyPaths(['v1' => $private2], ['v1' => $public2]);
        self::assertSame(0, $this->cacheEntryCount($jwt));
        $token2 = $jwt->createToken(['sub' => 'second'], 120, ['kid' => 'v1']);
        self::assertTrue($jwt->validateToken($token2));
        self::assertFalse($jwt->validateToken($token1));
    }

    public function testCacheIsIsolatedBetweenInstances(): void
    {
        $first = $this->newToken();
        $second = $this->newToken();
        $token = $first->createToken(['sub' => 'isolated']);

        self::assertTrue($first->validateToken($token));
        self::assertTrue($second->validateToken($token));
        self::assertSame(1, $this->cacheEntryCount($first));
        self::assertSame(1, $this->cacheEntryCount($second));

        $first->setRsaKeyPaths([], []);
        self::assertSame(0, $this->cacheEntryCount($first));
        self::assertSame(1, $this->cacheEntryCount($second));
    }

    public function testCloningKeepsPublicKeyCacheIsolated(): void
    {
        $original = $this->newToken();
        $token = $original->createToken(['sub' => 'clone']);
        self::assertTrue($original->validateToken($token));

        $clone = clone $original;
        self::assertSame(1, $this->cacheEntryCount($clone));

        $original->setRsaKeyPaths([], []);
        self::assertSame(0, $this->cacheEntryCount($original));
        self::assertSame(1, $this->cacheEntryCount($clone));
        self::assertTrue($clone->validateToken($token));
    }

    public function testCacheDoesNotCrossAlgorithmFamilies(): void
    {
        $rs = new JwToken('unused', 'RS256', $this->privatePath, $this->publicPath);
        $ps = new JwToken('unused', 'PS256', $this->privatePath, $this->publicPath);
        $rsToken = $rs->createToken(['sub' => 'rsa']);
        $psToken = $ps->createToken(['sub' => 'pss']);

        self::assertTrue($rs->validateToken($rsToken));
        self::assertTrue($ps->validateToken($psToken));
        self::assertSame(1, $this->cacheEntryCount($rs));
        self::assertSame(1, $this->cacheEntryCount($ps));
    }

    public function testCacheEntryCountIsBoundedForManyKeyPaths(): void
    {
        $privateKeys = [];
        $publicKeys = [];
        $publicContents = file_get_contents($this->publicPath);
        self::assertIsString($publicContents);

        for ($index = 0; $index < 20; ++$index) {
            $privateKeys['k' . $index] = $this->privatePath;
            $path = $this->temporaryFile($publicContents, 'cache-public-');
            $publicKeys['k' . $index] = $path;
        }

        $jwt = $this->newToken();
        $jwt->setRsaKeyPaths($privateKeys, $publicKeys);
        for ($index = 0; $index < 20; ++$index) {
            $token = $jwt->createToken(['sub' => 'bounded'], 120, ['kid' => 'k' . $index]);
            self::assertTrue($jwt->validateToken($token));
        }

        self::assertLessThanOrEqual(16, $this->cacheEntryCount($jwt));
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'RS256', $this->privatePath, $this->publicPath);
    }

    /** @return array{0: string, 1: string} */
    private function generateRsaKeyPair(): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $private = '';
        self::assertTrue(openssl_pkey_export($key, $private));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [
            $this->temporaryFile($private, 'cache-private-'),
            $this->temporaryFile($details['key'], 'cache-public-'),
        ];
    }

    private function temporaryFile(string $contents, string $prefix): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        self::assertIsString($path);
        self::assertNotFalse(file_put_contents($path, $contents));
        $this->temporaryFiles[] = $path;

        return $path;
    }

    private function cacheEntryCount(JwToken $jwt): int
    {
        $repositoryProperty = new ReflectionProperty(JwToken::class, 'publicKeyRepository');
        $repository = $repositoryProperty->getValue($jwt);
        self::assertIsObject($repository);

        $cacheProperty = new ReflectionProperty($repository, 'cache');
        $cache = $cacheProperty->getValue($repository);
        self::assertIsArray($cache);

        return count($cache);
    }
}
