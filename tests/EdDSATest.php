<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;

final class EdDSATest extends TestCase
{
    private string $ed25519Private;
    private string $ed25519Public;
    private string $ed448Private = '';
    private string $ed448Public = '';
    private bool $ed448Available = false;
    /** @var list<string> */
    private array $files = [];

    protected function setUp(): void
    {
        if (extension_loaded('sodium')) {
            $pair = sodium_crypto_sign_keypair();
            $this->ed25519Private = $this->writeFile(sodium_crypto_sign_secretkey($pair));
            $this->ed25519Public = $this->writeFile(sodium_crypto_sign_publickey($pair));
        }

        if (defined('OPENSSL_KEYTYPE_ED448')) {
            $key = @openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
            if ($key instanceof OpenSSLAsymmetricKey) {
                $details = openssl_pkey_get_details($key);
                $private = '';
                if (is_array($details) && is_string($details['key'] ?? null) && openssl_pkey_export($key, $private)) {
                    $this->ed448Private = $this->writeFile($private);
                    $this->ed448Public = $this->writeFile($details['key']);
                    $this->ed448Available = true;
                }
            }
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
    }

    public function testEd25519ConfiguredEdDsaRoundTripAndIndependentSodiumVerification(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('ext-sodium is required for Ed25519.');
        }
        $jwt = $this->newEd25519();
        $token = $jwt->createToken($this->claims());
        [$header, $payload, $signature] = explode('.', $token);
        self::assertSame('EdDSA', json_decode($this->decode($header), true, 512, JSON_THROW_ON_ERROR)['alg']);
        self::assertTrue($jwt->validateToken($token));
        self::assertTrue(sodium_crypto_sign_verify_detached($this->decode($signature), $header . '.' . $payload, file_get_contents($this->ed25519Public)));
    }

    public function testEd448ConfiguredEdDsaInteroperatesWithOpenSsl(): void
    {
        $this->requireEd448();
        $jwt = $this->newEd448();
        $token = $jwt->createToken($this->claims());
        [$header, $payload, $signature] = explode('.', $token);
        $public = openssl_pkey_get_public(file_get_contents($this->ed448Public));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $public);
        self::assertSame('EdDSA', json_decode($this->decode($header), true, 512, JSON_THROW_ON_ERROR)['alg']);
        self::assertSame(1, openssl_verify($header . '.' . $payload, $this->decode($signature), $public, 0));
        self::assertTrue($jwt->validateToken($token));
    }

    public function testCurveMustBeExplicitAndCanonical(): void
    {
        foreach ([null, 'ed25519', 'ED448', 'X25519'] as $curve) {
            try {
                new JwToken('unused', 'EdDSA', $this->ed25519Private ?? '', $this->ed25519Public ?? '', $curve);
                self::fail('Missing or noncanonical EdDSA curve configuration was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertStringContainsString('explicit Ed25519 or Ed448', $exception->getMessage());
            }
        }
    }

    public function testKidRotationUsesOnlyConfiguredCurveMapAndRejectsUnknownKid(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('ext-sodium is required for Ed25519.');
        }
        $pair = sodium_crypto_sign_keypair();
        $privateV2 = $this->writeFile(sodium_crypto_sign_secretkey($pair));
        $publicV2 = $this->writeFile(sodium_crypto_sign_publickey($pair));
        $jwt = $this->newEd25519();
        $jwt->setEd25519KeyPaths(['v2' => $privateV2], ['v2' => $publicV2]);
        $token = $jwt->createToken($this->claims(), 60, ['kid' => 'v2']);
        self::assertTrue($jwt->validateToken($token));

        $unknown = $this->signedEd25519Token(['alg' => 'EdDSA', 'typ' => 'JWT', 'kid' => 'missing']);
        $this->assertGenericRejection($jwt, $unknown);
    }

    public function testEd448KidRotationUsesOnlyItsConfiguredMap(): void
    {
        $this->requireEd448();
        $pair = openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $pair);
        $private = '';
        self::assertTrue(openssl_pkey_export($pair, $private));
        $details = openssl_pkey_get_details($pair);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);
        $privateV2 = $this->writeFile($private);
        $publicV2 = $this->writeFile($details['key']);

        $jwt = $this->newEd448();
        $jwt->setEd448KeyPaths(['v2' => $privateV2], ['v2' => $publicV2]);
        $token = $jwt->createToken($this->claims(), 60, ['kid' => 'v2']);
        self::assertTrue($jwt->validateToken($token));
        try {
            $jwt->createToken($this->claims(), 60, ['kid' => 'missing']);
            self::fail('Unknown kid must not fall back to the default Ed448 key.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Unknown kid for EdDSA algorithm.', $exception->getMessage());
        }
    }

    public function testEdDsaDoesNotAliasFullySpecifiedIdentifiersOrOtherAlgorithms(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('ext-sodium is required for Ed25519.');
        }
        $jwt = $this->newEd25519();
        $valid = $jwt->createToken($this->claims());
        foreach (['Ed25519', 'Ed448', 'eddsa', 'EDDSA', 'HS256', 'none'] as $algorithm) {
            $parts = explode('.', $valid);
            $header = json_decode($this->decode($parts[0]), true, 512, JSON_THROW_ON_ERROR);
            $header['alg'] = $algorithm;
            $parts[0] = $this->encode(json_encode($header, JSON_THROW_ON_ERROR));
            $this->assertGenericRejection($jwt, implode('.', $parts));
        }

        $ed25519 = new JwToken('unused', 'Ed25519', $this->ed25519Private, $this->ed25519Public);
        $this->assertGenericRejection($ed25519, $valid);
        if ($this->ed448Available) {
            $ed448 = new JwToken('unused', 'Ed448', $this->ed448Private, $this->ed448Public);
            $this->assertGenericRejection($ed448, $valid);
        }
    }

    public function testWrongCurveKeysAndTamperingFailClosed(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('ext-sodium is required for Ed25519.');
        }
        $jwt = $this->newEd25519();
        $token = $jwt->createToken($this->claims());
        $parts = explode('.', $token);
        $parts[2][0] = $parts[2][0] === 'A' ? 'B' : 'A';
        self::assertFalse($jwt->validateToken(implode('.', $parts)));
        $parts = explode('.', $token);
        $payload = json_decode($this->decode($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payload['sub'] = 'mallory';
        $parts[1] = $this->encode(json_encode($payload, JSON_THROW_ON_ERROR));
        self::assertFalse($jwt->validateToken(implode('.', $parts)));

        if ($this->ed448Available) {
            $wrongKey = new JwToken('unused', 'EdDSA', $this->ed448Private, $this->ed448Public, 'Ed25519');
            $this->assertThrowsGeneric(fn () => $wrongKey->createToken($this->claims()));
            $otherWrongKey = new JwToken('unused', 'EdDSA', $this->ed25519Private, $this->ed25519Public, 'Ed448');
            $this->assertThrowsGeneric(fn () => $otherWrongKey->createToken($this->claims()));
        }
    }

    public function testUnavailableSodiumBackendIsExplicitWithoutAffectingHmac(): void
    {
        if (!extension_loaded('sodium')) {
            self::markTestSkipped('This subprocess check requires Sodium to be installed.');
        }
        $script = 'require ' . var_export(dirname(__DIR__) . '/vendor/autoload.php', true) . '; try { new \\Omegaalfa\\Jwtoken\\JwToken("unused", "EdDSA", "", "", "Ed25519"); exit(2); } catch (\\InvalidArgumentException $e) { if ($e->getMessage() !== "Ed25519 requires ext-sodium.") exit(3); } $h = new \\Omegaalfa\\Jwtoken\\JwToken(str_repeat("k", 32), "HS256"); exit($h->validateToken($h->createToken(["sub" => "ok"])) ? 0 : 4);';
        $process = proc_open([PHP_BINARY, '-d', 'disable_functions=sodium_crypto_sign_detached,sodium_crypto_sign_verify_detached', '-r', $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), $stdout . $stderr);
    }

    public function testUnavailableOpenSslEd448BackendIsExplicitWithoutAffectingHmac(): void
    {
        if (OPENSSL_VERSION_NUMBER < 0x30000000) {
            self::markTestSkipped('OpenSSL provider isolation requires OpenSSL 3.');
        }
        $config = $this->writeFile("openssl_conf = openssl_init\n\n[openssl_init]\nproviders = providers\n\n[providers]\nbase = base_provider\n\n[base_provider]\nactivate = 1\n");
        $autoload = dirname(__DIR__) . '/vendor/autoload.php';
        $script = sprintf(
            'require %s; try { new \\Omegaalfa\\Jwtoken\\JwToken("unused", "EdDSA", "", "", "Ed448"); exit(2); } catch (\\InvalidArgumentException $e) { if ($e->getMessage() !== "Ed448 requires ext-openssl with an active OpenSSL 3 provider that supports Ed448.") exit(3); } $h = new \\Omegaalfa\\Jwtoken\\JwToken(str_repeat("k", 32), "HS256"); $t = $h->createToken(["sub" => "ok"]); exit($h->validateToken($t) ? 0 : 4);',
            var_export($autoload, true),
        );
        $process = proc_open([PHP_BINARY, '-r', $script], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, ['OPENSSL_CONF' => $config]);
        self::assertIsResource($process);
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        self::assertSame(0, proc_close($process), $stdout . $stderr);
    }

    private function newEd25519(): JwToken
    {
        return new JwToken('unused', 'EdDSA', $this->ed25519Private, $this->ed25519Public, 'Ed25519');
    }

    private function newEd448(): JwToken
    {
        return new JwToken('unused', 'EdDSA', $this->ed448Private, $this->ed448Public, 'Ed448');
    }

    /** @return array{sub:string,iat:int,exp:int,jti:string} */
    private function claims(): array
    {
        return ['sub' => 'alice', 'iat' => time(), 'exp' => time() + 3600, 'jti' => bin2hex(random_bytes(16))];
    }

    private function writeFile(string $contents): string
    {
        $path = tempnam(sys_get_temp_dir(), 'eddsa_');
        self::assertIsString($path);
        file_put_contents($path, $contents);
        $this->files[] = $path;

        return $path;
    }

    /** @param array<string, mixed> $header */
    private function signedEd25519Token(array $header): string
    {
        $headerPart = $this->encode(json_encode($header, JSON_THROW_ON_ERROR));
        $payloadPart = $this->encode(json_encode($this->claims(), JSON_THROW_ON_ERROR));
        $secret = file_get_contents($this->ed25519Private);
        self::assertIsString($secret);
        $signature = sodium_crypto_sign_detached($headerPart . '.' . $payloadPart, $secret);

        return $headerPart . '.' . $payloadPart . '.' . $this->encode($signature);
    }

    private function assertGenericRejection(JwToken $jwt, string $token): void
    {
        $this->assertThrowsGeneric(fn () => $jwt->validateToken($token));
    }

    private function assertThrowsGeneric(Closure $operation): void
    {
        try {
            $operation();
            self::fail('Expected the generic validation exception.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function requireEd448(): void
    {
        if (!$this->ed448Available) {
            self::markTestSkipped('The active OpenSSL provider does not support Ed448.');
        }
    }

    private function encode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function decode(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        self::assertIsString($decoded);

        return $decoded;
    }
}
