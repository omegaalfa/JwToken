<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use Omegaalfa\Jwtoken\InMemoryRevocationStore;
use PHPUnit\Framework\TestCase;

final class Ed448Test extends TestCase
{
    private const string RFC8032_BLANK_SEED = '6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b';
    private const string RFC8032_BLANK_PUBLIC = '5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180';
    private const string RFC8032_BLANK_SIGNATURE = '533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600';
    private const string RFC8032_ONE_BYTE_SEED = 'c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e';
    private const string RFC8032_ONE_BYTE_PUBLIC = '43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480';
    private const string RFC8032_ONE_BYTE_SIGNATURE = '26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00';

    private string $privateKeyPath = '';
    private string $publicKeyPath = '';
    private bool $backendSupportsEd448 = false;
    /** @var list<string> */
    private array $temporaryFiles = [];

    protected function setUp(): void
    {
        if (!defined('OPENSSL_KEYTYPE_ED448') || !function_exists('openssl_pkey_new')) {
            return;
        }

        $key = @openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            return;
        }

        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || ($details['type'] ?? null) !== constant('OPENSSL_KEYTYPE_ED448')) {
            return;
        }

        $privatePem = '';
        self::assertTrue(openssl_pkey_export($key, $privatePem));
        self::assertIsString($details['key'] ?? null);
        $this->privateKeyPath = $this->writeTemporaryFile($privatePem, 'ed448_private_');
        $this->publicKeyPath = $this->writeTemporaryFile($details['key'], 'ed448_public_');
        $this->backendSupportsEd448 = true;
    }

    protected function tearDown(): void
    {
        foreach ($this->temporaryFiles as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    public function testOpenSslEd448BackendIsAvailableAndExplicitlyRejectedWhenDisabled(): void
    {
        if ($this->backendSupportsEd448) {
            $token = $this->newToken();
            self::assertTrue($token->validateToken($token->createToken($this->validClaims())));

            return;
        }

        try {
            new JwToken('unused', 'Ed448');
            self::fail('Ed448 selection must fail when native OpenSSL Ed448 support is unavailable.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Ed448 requires ext-openssl with an active OpenSSL 3 provider that supports Ed448.', $exception->getMessage());
        }
    }

    public function testNativeGenerationExportReloadAndExactKeyTypeAndSizes(): void
    {
        $this->requireEd448();
        $key = openssl_pkey_get_private(file_get_contents($this->privateKeyPath));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertSame(constant('OPENSSL_KEYTYPE_ED448'), $details['type'] ?? null);
        self::assertSame(456, $details['bits'] ?? null);
        self::assertSame(57, strlen($details['ed448']['priv_key'] ?? ''));
        self::assertSame(57, strlen($details['ed448']['pub_key'] ?? ''));

        $publicKey = openssl_pkey_get_public(file_get_contents($this->publicKeyPath));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $publicKey);
        $publicDetails = openssl_pkey_get_details($publicKey);
        self::assertIsArray($publicDetails);
        self::assertSame(constant('OPENSSL_KEYTYPE_ED448'), $publicDetails['type'] ?? null);
        self::assertSame(57, strlen($publicDetails['ed448']['pub_key'] ?? ''));
        self::assertArrayNotHasKey('priv_key', $publicDetails['ed448']);
    }

    public function testRfc8032Section74OfficialBlankAndOneByteVectors(): void
    {
        $blankSeed = hex2bin(self::RFC8032_BLANK_SEED);
        $blankPublic = hex2bin(self::RFC8032_BLANK_PUBLIC);
        $blankSignature = hex2bin(self::RFC8032_BLANK_SIGNATURE);
        self::assertIsString($blankSeed);
        self::assertIsString($blankPublic);
        self::assertIsString($blankSignature);
        self::assertSame(57, strlen($blankSeed));
        self::assertSame(57, strlen($blankPublic));
        self::assertSame(114, strlen($blankSignature));

        $blankPrivateKey = openssl_pkey_get_private($this->privatePemFromSeed($blankSeed));
        $blankPublicKey = openssl_pkey_get_public($this->publicPemFromBytes($blankPublic));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $blankPrivateKey);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $blankPublicKey);
        $details = openssl_pkey_get_details($blankPrivateKey);
        self::assertIsArray($details);
        self::assertSame($blankPublic, $details['ed448']['pub_key'] ?? null);
        self::assertTrue(openssl_sign('', $signature, $blankPrivateKey, 0));
        self::assertSame($blankSignature, $signature);
        self::assertSame(1, openssl_verify('', $blankSignature, $blankPublicKey, 0));

        $oneByteSeed = hex2bin(self::RFC8032_ONE_BYTE_SEED);
        $oneBytePublic = hex2bin(self::RFC8032_ONE_BYTE_PUBLIC);
        $oneByteSignature = hex2bin(self::RFC8032_ONE_BYTE_SIGNATURE);
        self::assertIsString($oneByteSeed);
        self::assertIsString($oneBytePublic);
        self::assertIsString($oneByteSignature);
        $oneBytePrivateKey = openssl_pkey_get_private($this->privatePemFromSeed($oneByteSeed));
        $oneBytePublicKey = openssl_pkey_get_public($this->publicPemFromBytes($oneBytePublic));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $oneBytePrivateKey);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $oneBytePublicKey);
        self::assertTrue(openssl_sign("\x03", $signature, $oneBytePrivateKey, 0));
        self::assertSame($oneByteSignature, $signature);
        self::assertSame(1, openssl_verify("\x03", $oneByteSignature, $oneBytePublicKey, 0));
    }

    public function testPureEd448DoesNotMatchContextOrEd448phVectors(): void
    {
        $seed = hex2bin(self::RFC8032_ONE_BYTE_SEED);
        $public = hex2bin(self::RFC8032_ONE_BYTE_PUBLIC);
        self::assertIsString($seed);
        self::assertIsString($public);
        $privateKey = openssl_pkey_get_private($this->privatePemFromSeed($seed));
        $publicKey = openssl_pkey_get_public($this->publicPemFromBytes($public));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $privateKey);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $publicKey);

        $contextSignature = hex2bin('d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d5428407e85dcbc98a49155c13764e66c3c00');
        self::assertIsString($contextSignature);
        self::assertNotSame(hex2bin(self::RFC8032_ONE_BYTE_SIGNATURE), $contextSignature);
        self::assertSame(0, openssl_verify("\x03", $contextSignature, $publicKey, 0));

        $phSeed = hex2bin('833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49');
        $phPublic = hex2bin('259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880');
        $phSignature = hex2bin('822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae381f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3ad203df7dc7ce360c3cd3696d9d9fab90f00');
        self::assertIsString($phSeed);
        self::assertIsString($phPublic);
        $phPublicKey = openssl_pkey_get_public($this->publicPemFromBytes($phPublic));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $phPublicKey);
        self::assertNotSame(hex2bin(self::RFC8032_ONE_BYTE_SIGNATURE), $phSignature);
        self::assertSame(0, openssl_verify('abc', $phSignature, $phPublicKey, 0));
    }

    public function testCreatesAndVerifiesCanonicalJoseEd448JwtDeterministically(): void
    {
        $this->requireEd448();
        $claims = ['sub' => 'alice', 'iat' => time(), 'exp' => time() + 3600, 'jti' => str_repeat('a', 32)];
        $jwt = $this->newToken();
        $token1 = $jwt->createToken($claims);
        $token2 = $jwt->createToken($claims);
        self::assertSame($token1, $token2);

        [$headerSegment, , $signatureSegment] = explode('.', $token1);
        $header = json_decode($this->decodeBase64Url($headerSegment), true, 512, JSON_THROW_ON_ERROR);
        $signature = $this->decodeBase64Url($signatureSegment);
        self::assertSame('Ed448', $header['alg'] ?? null);
        self::assertSame('JWT', $header['typ'] ?? null);
        self::assertSame(114, strlen($signature));
        self::assertSame(152, strlen($signatureSegment));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{152}$/D', $signatureSegment);
        self::assertTrue($jwt->validateToken($token1));
    }

    public function testKidBasedKeyRotationAndUnknownKidFailClosed(): void
    {
        $this->requireEd448();
        [$privateV2, $publicV2] = $this->generateEd448KeyPair();
        $jwt = $this->newToken();
        $jwt->setEd448KeyPaths(['v1' => $this->privateKeyPath, 'v2' => $privateV2], ['v1' => $this->publicKeyPath, 'v2' => $publicV2]);
        $token = $jwt->createToken($this->validClaims(), 120, ['kid' => 'v2']);
        self::assertTrue($jwt->validateToken($token));

        $header = ['alg' => 'Ed448', 'typ' => 'JWT', 'kid' => 'missing'];
        $forged = $this->signedToken($header, $this->validClaims(), $this->privateKeyPath);
        $this->assertRejects($jwt, $forged);

        foreach (['../../etc/passwd', '../private.pem'] as $kid) {
            $forged = $this->signedToken(['alg' => 'Ed448', 'typ' => 'JWT', 'kid' => $kid], $this->validClaims(), $this->privateKeyPath);
            $this->assertRejects($jwt, $forged);
        }
    }

    public function testRejectsOtherAlgorithmsAndKeyFamilies(): void
    {
        $this->requireEd448();
        $ed25519 = $this->generateOpenSslKeyPair(constant('OPENSSL_KEYTYPE_ED25519'));
        $x448 = $this->generateOpenSslKeyPair(constant('OPENSSL_KEYTYPE_X448'));
        $x25519 = $this->generateOpenSslKeyPair(constant('OPENSSL_KEYTYPE_X25519'));
        $rsa = $this->generateOpenSslKeyPair(OPENSSL_KEYTYPE_RSA, ['private_key_bits' => 2048]);
        $wrongKeyPairs = [$ed25519, $x448, $x25519, $rsa];
        foreach (['prime256v1', 'secp256k1', 'secp384r1', 'secp521r1'] as $curve) {
            $wrongKeyPairs[] = $this->generateOpenSslKeyPair(OPENSSL_KEYTYPE_EC, ['curve_name' => $curve]);
        }
        if (defined('OPENSSL_KEYTYPE_DSA')) {
            $dsa = @openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_DSA'), 'private_key_bits' => 2048]);
            if ($dsa instanceof OpenSSLAsymmetricKey) {
                $privatePem = '';
                self::assertTrue(openssl_pkey_export($dsa, $privatePem));
                $details = openssl_pkey_get_details($dsa);
                self::assertIsArray($details);
                $wrongKeyPairs[] = [
                    $this->writeTemporaryFile($privatePem, 'ed448_dsa_private_'),
                    $this->writeTemporaryFile($details['key'], 'ed448_dsa_public_'),
                ];
            }
        }

        foreach ($wrongKeyPairs as [$privatePath, $publicPath]) {
            $jwt = new JwToken('unused', 'Ed448', $privatePath, $publicPath);
            $this->assertThrowsInvalidToken(fn () => $jwt->createToken($this->validClaims()));
            $this->assertRejects(new JwToken('unused', 'Ed448', $this->privateKeyPath, $publicPath), $this->newToken()->createToken($this->validClaims()));
        }

        $validEd448Token = $this->newToken()->createToken($this->validClaims());
        foreach (['ED448', 'ed448', ' Ed448', 'Ed448 ', 'EdDSA', 'Ed25519', 'HS256', 'RS256', 'ES256K'] as $headerAlgorithm) {
            $parts = explode('.', $validEd448Token);
            $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
            $header['alg'] = $headerAlgorithm;
            $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
            $this->assertRejects($this->newToken(), implode('.', $parts));
        }

        try {
            new JwToken('unused', 'EdDSA', $this->privateKeyPath, $this->publicKeyPath);
            self::fail('Legacy EdDSA must require an explicit curve configuration.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('EdDSA requires an explicit Ed25519 or Ed448 curve configuration.', $exception->getMessage());
        }
    }

    public function testOtherAlgorithmsRejectEd448KeysWithoutChangingTheirBackends(): void
    {
        $this->requireEd448();
        $token = $this->newToken()->createToken($this->validClaims());

        $ed25519Pair = sodium_crypto_sign_keypair();
        $ed25519Private = $this->writeTemporaryFile(sodium_crypto_sign_secretkey($ed25519Pair), 'ed448_cross_ed25519_private_');
        $ed25519 = new JwToken('unused', 'Ed25519', $ed25519Private, $this->publicKeyPath);
        $this->assertRejects($ed25519, $ed25519->createToken($this->validClaims()));

        $ec = new JwToken('unused', 'ES256K', $this->privateKeyPath, $this->publicKeyPath);
        $this->assertThrowsInvalidToken(fn () => $ec->createToken($this->validClaims()));

        $rsa = new JwToken('unused', 'RS256', $this->privateKeyPath, $this->publicKeyPath);
        $this->assertRejects($rsa, $token);
        $this->assertThrows(fn () => $rsa->createToken($this->validClaims()));

        if (PHP_VERSION_ID >= 80600) {
            $pss = new JwToken('unused', 'PS256', $this->privateKeyPath, $this->publicKeyPath);
            $this->assertRejects($pss, $token);
            $this->assertThrows(fn () => $pss->createToken($this->validClaims()));
        }
    }

    public function testRejectsMalformedPrivateAndPublicKeysAndMismatchedPublicKey(): void
    {
        $this->requireEd448();
        $other = $this->generateEd448KeyPair();

        foreach (['not a key', substr(file_get_contents($this->privateKeyPath), 0, 30), file_get_contents($this->publicKeyPath)] as $invalidPrivate) {
            $private = $this->writeTemporaryFile($invalidPrivate, 'ed448_invalid_private_');
            $jwt = new JwToken('unused', 'Ed448', $private, $this->publicKeyPath);
            $this->assertThrowsInvalidToken(fn () => $jwt->createToken($this->validClaims()));
        }

        foreach (['not a key', substr(file_get_contents($this->publicKeyPath), 0, 30)] as $invalidPublic) {
            $public = $this->writeTemporaryFile($invalidPublic, 'ed448_invalid_public_');
            $jwt = new JwToken('unused', 'Ed448', $this->privateKeyPath, $public);
            $this->assertRejects($jwt, $jwt->createToken($this->validClaims()));
        }

        $wrongPublic = new JwToken('unused', 'Ed448', $this->privateKeyPath, $other[1]);
        self::assertFalse($wrongPublic->validateToken($this->newToken()->createToken($this->validClaims())));
        $publicOnly = new JwToken('unused', 'Ed448', $this->publicKeyPath, $this->publicKeyPath);
        $this->assertThrowsInvalidToken(fn () => $publicOnly->createToken($this->validClaims()));
    }

    public function testRejectsMalformedSignaturesPayloadAndEmbeddedKeyHeaders(): void
    {
        $this->requireEd448();
        $jwt = $this->newToken();
        $validToken = $jwt->createToken($this->validClaims());
        [$header, $payload, $signature] = explode('.', $validToken);

        foreach ([0, 63, 64, 113, 115] as $length) {
            $candidate = $header . '.' . $payload . '.' . $this->encodeBase64Url(str_repeat("\0", $length));
            $this->assertRejects($jwt, $candidate);
        }

        foreach ([str_repeat("\0", 114), str_repeat("\xff", 114)] as $malformedSignature) {
            $candidate = $header . '.' . $payload . '.' . $this->encodeBase64Url($malformedSignature);
            $this->assertRejects($jwt, $candidate);
        }

        $parts = explode('.', $validToken);
        $parts[2][30] = $parts[2][30] === 'A' ? 'B' : 'A';
        $this->assertRejects($jwt, implode('.', $parts));

        $changedPayload = json_decode($this->decodeBase64Url($payload), true, 512, JSON_THROW_ON_ERROR);
        $changedPayload['sub'] = 'mallory';
        $this->assertRejects($jwt, $header . '.' . $this->encodeBase64Url(json_encode($changedPayload, JSON_THROW_ON_ERROR)) . '.' . $signature);

        [$attackerPrivate, ] = $this->generateEd448KeyPair();
        foreach ([
            ['jwk' => ['kty' => 'OKP', 'crv' => 'Ed448', 'x' => 'attacker-controlled']],
            ['jku' => 'https://attacker.invalid/jwks.json'],
            ['x5u' => 'https://attacker.invalid/cert.pem'],
            ['x5c' => ['attacker-certificate']],
        ] as $untrusted) {
            $signed = $this->signedToken(['alg' => 'Ed448', 'typ' => 'JWT'] + $untrusted, $this->validClaims(), $attackerPrivate);
            $this->assertRejects($jwt, $signed);
        }

        $this->assertRejects($jwt, 'not.a.jwt');
        $this->assertRejects($jwt, $header . '.' . $payload . '.');
    }

    public function testExistingSubjectTemporalIssuerAudienceAndRevocationChecksApply(): void
    {
        $this->requireEd448();
        $jwt = $this->newToken();
        $valid = $this->validClaims() + ['iss' => 'issuer-1', 'aud' => 'service-1'];
        $validToken = $this->signedToken(['alg' => 'Ed448', 'typ' => 'JWT'], $valid, $this->privateKeyPath);

        $jwt->expectedSubject = 'mallory';
        self::assertFalse($jwt->validateToken($validToken));
        $jwt->expectedSubject = null;
        $jwt->expectedIssuer = 'other-issuer';
        self::assertFalse($jwt->validateToken($validToken));
        $jwt->expectedIssuer = null;
        $jwt->expectedAudience = 'other-service';
        self::assertFalse($jwt->validateToken($validToken));
        $jwt->expectedAudience = null;
        self::assertTrue($jwt->validateToken($validToken));

        foreach ([
            ['exp' => time() - 7200],
            ['nbf' => time() + 7200],
            ['iat' => time() + 7200],
            ['iat' => time() - 2 * 365 * 24 * 60 * 60],
            ['exp' => 'later'],
            ['nbf' => true],
            ['iat' => 'soon'],
        ] as $override) {
            $claims = array_replace($this->validClaims(), $override);
            $this->assertRejects($jwt, $this->signedToken(['alg' => 'Ed448', 'typ' => 'JWT'], $claims, $this->privateKeyPath));
        }

        $revokedClaims = $this->validClaims();
        $revokedToken = $this->signedToken(['alg' => 'Ed448', 'typ' => 'JWT'], $revokedClaims, $this->privateKeyPath);
        $jwt->revocationStore = new InMemoryRevocationStore([$revokedClaims['jti']]);
        $jwt->setRequireJtiForRevocation(true);
        self::assertFalse($jwt->validateToken($revokedToken));

        $missingJti = $this->validClaims();
        unset($missingJti['jti']);
        $this->assertRejects($jwt, $this->signedToken(['alg' => 'Ed448', 'typ' => 'JWT'], $missingJti, $this->privateKeyPath));
    }

    public function testOpenSslCliInteroperabilityUsesRawEd448Signatures(): void
    {
        $this->requireEd448();
        $cliVersion = $this->runOpenSslCli(['openssl', 'version']);
        self::assertSame(0, $cliVersion['status'], $cliVersion['stderr']);

        $token = $this->newToken()->createToken($this->validClaims());
        [$header, $payload, $signatureSegment] = explode('.', $token);
        $signingInputPath = $this->writeTemporaryFile($header . '.' . $payload, 'ed448_input_');
        $signaturePath = $this->writeTemporaryFile($this->decodeBase64Url($signatureSegment), 'ed448_signature_');
        $verify = $this->runOpenSslCli([
            'openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', $this->publicKeyPath,
            '-in', $signingInputPath, '-sigfile', $signaturePath,
        ]);
        self::assertSame(0, $verify['status'], $verify['stderr']);
        self::assertStringContainsString('Signature Verified Successfully', $verify['stdout']);

        $fixtureMessage = $this->writeTemporaryFile("\x03", 'ed448_rfc_message_');
        $fixtureSignature = $this->writeTemporaryFile('', 'ed448_cli_signature_');
        $rfcPrivate = $this->writeTemporaryFile($this->privatePemFromSeed(hex2bin(self::RFC8032_ONE_BYTE_SEED)), 'ed448_rfc_private_');
        $sign = $this->runOpenSslCli([
            'openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', $rfcPrivate,
            '-in', $fixtureMessage, '-out', $fixtureSignature,
        ]);
        self::assertSame(0, $sign['status'], $sign['stderr']);
        self::assertSame(hex2bin(self::RFC8032_ONE_BYTE_SIGNATURE), file_get_contents($fixtureSignature));
    }

    public function testProviderWithoutEd448FailsExplicitlyButHmacRemainsUsable(): void
    {
        if (OPENSSL_VERSION_NUMBER < 0x30000000) {
            self::markTestSkipped('OpenSSL provider isolation requires OpenSSL 3.');
        }

        $config = $this->writeTemporaryFile(
            "openssl_conf = openssl_init\n\n[openssl_init]\nproviders = providers\n\n[providers]\nbase = base_provider\n\n[base_provider]\nactivate = 1\n",
            'ed448_openssl_config_',
        );
        $autoload = dirname(__DIR__) . '/vendor/autoload.php';
        $script = sprintf(
            'require %s; try { new \\Omegaalfa\\Jwtoken\\JwToken("unused", "Ed448"); exit(2); } catch (\\InvalidArgumentException $e) { if ($e->getMessage() !== "Ed448 requires ext-openssl with an active OpenSSL 3 provider that supports Ed448.") { exit(3); } } $c="Omegaalfa\\\\Jwtoken\\\\JwToken"; $h=new $c(str_repeat("k",32),"HS256"); $t=$h->createToken(["sub"=>"ok"]); exit($h->validateToken($t) ? 0 : 4);',
            var_export($autoload, true),
        );
        $result = $this->runPhpSubprocess($script, ['OPENSSL_CONF' => $config]);
        self::assertSame(0, $result['status'], $result['stderr']);
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'Ed448', $this->privateKeyPath, $this->publicKeyPath);
    }

    /** @return array{sub:string,iat:int,exp:int,jti:string} */
    private function validClaims(): array
    {
        return ['sub' => 'alice', 'iat' => time(), 'exp' => time() + 3600, 'jti' => bin2hex(random_bytes(16))];
    }

    /** @return array{0:string,1:string} */
    private function generateEd448KeyPair(): array
    {
        $key = openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $privatePem = '';
        self::assertTrue(openssl_pkey_export($key, $privatePem));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertSame(constant('OPENSSL_KEYTYPE_ED448'), $details['type'] ?? null);

        return [
            $this->writeTemporaryFile($privatePem, 'ed448_private_'),
            $this->writeTemporaryFile($details['key'], 'ed448_public_'),
        ];
    }

    /** @param array<string, mixed> $options
     *  @return array{0:string,1:string}
     */
    private function generateOpenSslKeyPair(int $type, array $options = []): array
    {
        $key = openssl_pkey_new(['private_key_type' => $type] + $options);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $privatePem = '';
        self::assertTrue(openssl_pkey_export($key, $privatePem));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);

        return [
            $this->writeTemporaryFile($privatePem, 'ed448_other_private_'),
            $this->writeTemporaryFile($details['key'], 'ed448_other_public_'),
        ];
    }

    private function privatePemFromSeed(string $seed): string
    {
        self::assertSame(57, strlen($seed));

        return $this->pem('PRIVATE KEY', hex2bin('3047020100300506032b6571043b0439') . $seed);
    }

    private function publicPemFromBytes(string $publicKey): string
    {
        self::assertSame(57, strlen($publicKey));

        return $this->pem('PUBLIC KEY', hex2bin('3043300506032b6571033a00') . $publicKey);
    }

    private function pem(string $label, string $der): string
    {
        return '-----BEGIN ' . $label . "-----\n" . chunk_split(base64_encode($der), 64, "\n") . '-----END ' . $label . "-----\n";
    }

    private function signedToken(array $header, array $claims, string $privatePath): string
    {
        $headerSegment = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $payloadSegment = $this->encodeBase64Url(json_encode($claims, JSON_THROW_ON_ERROR));
        $privateKey = openssl_pkey_get_private(file_get_contents($privatePath));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $privateKey);
        self::assertTrue(openssl_sign($headerSegment . '.' . $payloadSegment, $signature, $privateKey, 0));

        return $headerSegment . '.' . $payloadSegment . '.' . $this->encodeBase64Url($signature);
    }

    private function assertRejects(JwToken $jwt, string $token): void
    {
        try {
            self::assertFalse($jwt->validateToken($token));
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function assertThrowsInvalidToken(Closure $operation): void
    {
        try {
            $operation();
            self::fail('Invalid key material was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function assertThrows(Closure $operation): void
    {
        try {
            $operation();
        } catch (Throwable) {
            return;
        }

        self::fail('An incompatible key was accepted.');
    }

    /** @param list<string> $command
     *  @param array<string, string>|null $environment
     *  @return array{status:int,stdout:string,stderr:string}
     */
    private function runOpenSslCli(array $command, ?array $environment = null): array
    {
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, $environment);
        self::assertIsResource($process, 'OpenSSL CLI is required for this interoperability test.');
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return ['status' => proc_close($process), 'stdout' => $stdout, 'stderr' => $stderr];
    }

    /** @param array<string, string> $environment
     *  @return array{status:int,stdout:string,stderr:string}
     */
    private function runPhpSubprocess(string $script, array $environment): array
    {
        return $this->runOpenSslCli([PHP_BINARY, '-r', $script], $environment);
    }

    private function writeTemporaryFile(string $contents, string $prefix): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        self::assertIsString($path);
        file_put_contents($path, $contents);
        $this->temporaryFiles[] = $path;

        return $path;
    }

    private function requireEd448(): void
    {
        if (!$this->backendSupportsEd448) {
            self::markTestSkipped('The active OpenSSL provider does not support Ed448.');
        }
    }

    private function encodeBase64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    private function decodeBase64Url(string $value): string
    {
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        self::assertIsString($decoded);

        return $decoded;
    }
}
