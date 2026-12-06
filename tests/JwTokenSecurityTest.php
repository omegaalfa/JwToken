<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;

final class JwTokenSecurityTest extends TestCase
{
    private const string SECRET = 'this-is-a-secure-32-byte-secret-key-for-testing';
    private const string ISSUER = 'https://example-issuer';
    private const string AUDIENCE = 'example-audience';
    private const string GENERIC_ERROR = 'Invalid token.';

    /** @var list<string> */
    private array $temporaryFiles = [];

    private JwToken $jwt;

    protected function setUp(): void
    {
        $this->jwt = new JwToken(self::SECRET);
        $this->jwt->expectedIssuer = self::ISSUER;
        $this->jwt->expectedAudience = self::AUDIENCE;
    }

    protected function tearDown(): void
    {
        foreach ($this->temporaryFiles as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    /**
     * @param array<string, mixed> $header
     * @param array<string, mixed> $claims
     * @throws JsonException
     */
    private function createHmacToken(
        array $header,
        array $claims = [],
        string $secret = self::SECRET,
        ?string $signature = null,
    ): string {
        $payload = array_replace([
            'sub' => 'user-123',
            'exp' => time() + 120,
            'iat' => time(),
            'jti' => str_repeat('a', 16),
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
        ], $claims);

        $encodedHeader = $this->base64UrlEncode(json_encode($header, JSON_THROW_ON_ERROR));
        $encodedPayload = $this->base64UrlEncode(json_encode($payload, JSON_THROW_ON_ERROR));
        $signingInput = $encodedHeader . '.' . $encodedPayload;
        $encodedSignature = $signature ?? $this->base64UrlEncode(hash_hmac('sha256', $signingInput, $secret, true));

        return $signingInput . '.' . $encodedSignature;
    }

    private function createHmacTokenFromJson(
        string $headerJson,
        string $payloadJson,
        string $secret = self::SECRET,
    ): string {
        $encodedHeader = $this->base64UrlEncode($headerJson);
        $encodedPayload = $this->base64UrlEncode($payloadJson);
        $signingInput = $encodedHeader . '.' . $encodedPayload;

        return $signingInput . '.' . $this->base64UrlEncode(hash_hmac('sha256', $signingInput, $secret, true));
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }

    /**
     * @param callable(): mixed $validator
     */
    private function assertGenericValidationException(callable $validator): void
    {
        try {
            $validator();
            $this->fail('Expected generic token validation exception.');
        } catch (InvalidArgumentException $exception) {
            $this->assertSame(self::GENERIC_ERROR, $exception->getMessage());
        }
    }

    /**
     * @return array{private: string, public: string}
     */
    private function createRsaKeyPair(int $bits = 2048): array
    {
        $resource = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ]);
        $this->assertNotFalse($resource);

        $privateKey = '';
        $this->assertTrue(openssl_pkey_export($resource, $privateKey));

        $details = openssl_pkey_get_details($resource);
        $this->assertIsArray($details);
        $publicKey = $details['key'] ?? null;
        $this->assertIsString($publicKey);

        $privatePath = tempnam(sys_get_temp_dir(), 'jwtoken-security-private-');
        $publicPath = tempnam(sys_get_temp_dir(), 'jwtoken-security-public-');
        $this->assertIsString($privatePath);
        $this->assertIsString($publicPath);
        $this->assertNotFalse(file_put_contents($privatePath, $privateKey));
        $this->assertNotFalse(file_put_contents($publicPath, $publicKey));

        $this->temporaryFiles[] = $privatePath;
        $this->temporaryFiles[] = $publicPath;

        return ['private' => $privatePath, 'public' => $publicPath];
    }

    public function testAlgorithmNoneVariantsAreRejectedWithAndWithoutSignature(): void
    {
        foreach (['none', 'NONE', 'None', ''] as $algorithm) {
            foreach ([true, false] as $withSignature) {
                $token = $this->createHmacToken(
                    ['alg' => $algorithm, 'typ' => 'JWT'],
                    [],
                    self::SECRET,
                    $withSignature ? null : '',
                );

                $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
            }
        }
    }

    public function testNoneAlgorithmIsRejectedDuringConstruction(): void
    {
        foreach (['none', 'NONE', 'None', ''] as $algorithm) {
            $this->expectException(InvalidArgumentException::class);
            new JwToken(self::SECRET, $algorithm);
        }
    }

    public function testRsaVerifierRejectsHs256PublicKeyConfusion(): void
    {
        $keys = $this->createRsaKeyPair();
        $rsa = new JwToken(self::SECRET, 'RS256', $keys['private'], $keys['public']);
        $publicKey = file_get_contents($keys['public']);
        $this->assertIsString($publicKey);

        $token = $this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            [],
            $publicKey,
        );

        $this->assertGenericValidationException(fn (): bool => $rsa->validateToken($token));
    }

    public function testHmacVerifierRejectsRs256Header(): void
    {
        $token = $this->createHmacToken(['alg' => 'RS256', 'typ' => 'JWT']);

        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
    }

    public function testPemKeysCannotBeConfiguredAsHmacSecrets(): void
    {
        $keys = $this->createRsaKeyPair();

        foreach ([$keys['private'], $keys['public']] as $path) {
            $pem = file_get_contents($path);
            $this->assertIsString($pem);

            $this->expectException(InvalidArgumentException::class);
            new JwToken($pem, 'HS256');
        }
    }

    public function testHmacRotationRejectsWeakSecrets(): void
    {
        foreach (['HS256' => 31, 'HS384' => 47, 'HS512' => 63] as $algorithm => $length) {
            $jwt = new JwToken(str_repeat('s', 64), $algorithm);

            try {
                $jwt->setHmacKeys(['v1' => str_repeat('a', $length)]);
                self::fail("Weak $algorithm rotation key was accepted.");
            } catch (InvalidArgumentException $exception) {
                self::assertStringContainsString('HMAC secret must be at least', $exception->getMessage());
            }
        }
    }

    public function testRsaAlgorithmsRejectRsaKeysBelow2048Bits(): void
    {
        $keys = $this->createRsaKeyPair(1024);

        foreach (['RS256', 'RS384', 'RS512'] as $algorithm) {
            $jwt = new JwToken('unused', $algorithm, $keys['private'], $keys['public']);

            try {
                $jwt->createToken(['sub' => 'user-123']);
                self::fail("Weak $algorithm RSA key was accepted.");
            } catch (Throwable $exception) {
                self::assertStringContainsString('Authentication configuration error', $exception->getMessage());
            }
        }
    }

    public function testNonObjectJsonHeaderUsesGenericValidationError(): void
    {
        $encode = fn (string $value): string => rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
        $payload = $encode(json_encode(['exp' => time() + 60], JSON_THROW_ON_ERROR));

        $this->assertGenericValidationException(
            fn (): bool => $this->jwt->validateToken($encode('null') . '.' . $payload . '.AA'),
        );
    }

    public function testDuplicateJosePropertiesAreRejectedAfterValidSigning(): void
    {
        $payload = json_encode([
            'sub' => 'user-123',
            'exp' => time() + 120,
            'iat' => time(),
            'jti' => str_repeat('a', 16),
            'iss' => self::ISSUER,
            'aud' => self::AUDIENCE,
        ], JSON_THROW_ON_ERROR);

        $headers = [
            '{"alg":"HS256","alg":"HS256","typ":"JWT"}',
            '{"alg":"HS256","kid":"known","kid":"known","typ":"JWT"}',
            '{"alg":"HS256","typ":"JWT","typ":"JWT"}',
            '{"alg":"HS256","crit":["b64"],"crit":["b64"],"typ":"JWT"}',
            '{"alg":"HS256","b64":true,"b64":true,"typ":"JWT"}',
            '{"alg":"HS256","\\u0061lg":"HS256","typ":"JWT"}',
        ];

        $this->jwt->setHmacKeys(['known' => self::SECRET]);
        foreach ($headers as $header) {
            $token = $this->createHmacTokenFromJson($header, $payload);
            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }
    }

    public function testDuplicatePayloadPropertiesAreRejectedAfterValidSigning(): void
    {
        $payloads = [
            '{"sub":"user-123","sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}',
            '{"sub":"user-123","exp":' . (time() + 120) . ',"exp":' . (time() + 120) . ',"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}',
            '{"sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","jti":"bbbbbbbbbbbbbbbb","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}',
            '{"sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '","custom":{"x":1,"x":2}}',
            '{"sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '","items":[{"x":1,"x":2}]}',
        ];

        foreach ($payloads as $payload) {
            $token = $this->createHmacTokenFromJson('{"alg":"HS256","typ":"JWT"}', $payload);
            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }
    }

    public function testDistinctObjectsAndJsonLikeStringsRemainValid(): void
    {
        $payload = '{"sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '","objects":[{"x":1},{"x":2}],"text":"{\\"x\\":1,\\"x\\":2}"}';
        $token = $this->createHmacTokenFromJson('{"alg":"HS256","typ":"JWT"}', $payload);

        self::assertTrue($this->jwt->validateToken($token));
    }

    public function testMalformedJsonStillUsesGenericValidationError(): void
    {
        $token = $this->createHmacTokenFromJson('{"alg":"HS256","typ":"JWT"}', '{"sub":');

        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
    }

    public function testExpectedSubjectIsOptionalAndStrict(): void
    {
        $matching = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['sub' => 'user-123']);
        self::assertTrue($this->jwt->validateToken($matching));

        $this->jwt->expectedSubject = 'user-123';
        self::assertTrue($this->jwt->validateToken($matching));

        foreach ([
            ['sub' => 'User-123'],
            ['sub' => ' user-123'],
            ['sub' => 123],
            ['sub' => true],
            ['sub' => ['user-123']],
            ['sub' => null],
        ] as $claims) {
            self::assertFalse($this->jwt->validateToken($this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], $claims)));
        }
    }

    public function testExpectedSubjectRejectsMissingSubjectAndAcceptsUnicode(): void
    {
        $this->jwt->expectedSubject = 'usuário-123';
        self::assertTrue($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['sub' => 'usuário-123'],
        )));

        $payload = '{"exp":' . (time() + 120) . ',"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}';
        $this->assertFalse($this->jwt->validateToken($this->createHmacTokenFromJson('{"alg":"HS256","typ":"JWT"}', $payload)));
    }

    public function testNonCanonicalAlgorithmHeaderIsRejected(): void
    {
        foreach (['hs256', 'Hs256', 'RS256 ', "HS256\n", 'unknown'] as $algorithm) {
            $token = $this->createHmacToken(['alg' => $algorithm, 'typ' => 'JWT']);
            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }
    }

    public function testMandatoryRevocationRequiresValidJti(): void
    {
        $this->jwt->revocationStore = new \Omegaalfa\Jwtoken\InMemoryRevocationStore();
        $this->jwt->setRequireJtiForRevocation(true);

        $payloadWithoutJti = '{"sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}';
        self::assertFalse($this->jwt->validateToken($this->createHmacTokenFromJson('{"alg":"HS256","typ":"JWT"}', $payloadWithoutJti)));

        foreach (['', 123, true, str_repeat('a', 15), str_repeat('a', 129)] as $jti) {
            $claims = ['jti' => $jti];
            self::assertFalse($this->jwt->validateToken($this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], $claims)));
        }

        self::assertTrue($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['jti' => str_repeat('a', 16)],
        )));
    }

    public function testConfiguredRevocationRejectsInvalidPresentJti(): void
    {
        $this->jwt->revocationStore = new \Omegaalfa\Jwtoken\InMemoryRevocationStore();

        foreach (['short', 123, null] as $jti) {
            self::assertFalse($this->jwt->validateToken($this->createHmacToken(
                ['alg' => 'HS256', 'typ' => 'JWT'],
                ['jti' => $jti],
            )));
        }
    }

    public function testScheduledActivationDoesNotWriteToErrorLog(): void
    {
        $logPath = tempnam(sys_get_temp_dir(), 'jwtoken-log-');
        self::assertIsString($logPath);
        $this->temporaryFiles[] = $logPath;
        $previousErrorLog = ini_get('error_log');
        ini_set('error_log', $logPath);

        try {
            $this->jwt->createToken(['iat' => time(), 'nbf' => time() + 3600]);
        } finally {
            ini_set('error_log', is_string($previousErrorLog) ? $previousErrorLog : '');
        }

        self::assertSame('', file_get_contents($logPath));
    }

    public function testRevocationStoreExceptionsFailClosedWithGenericError(): void
    {
        $this->jwt->revocationStore = new class () implements \Omegaalfa\Jwtoken\RevocationStoreInterface {
            public function isRevoked(string $jti): bool
            {
                throw new RuntimeException('backend unavailable');
            }
        };

        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken(
            $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT']),
        ));
    }

    public function testPipelineStopsBeforeRevocationWhenSignatureIsInvalid(): void
    {
        $this->jwt->revocationStore = new class () implements \Omegaalfa\Jwtoken\RevocationStoreInterface {
            public function isRevoked(string $jti): bool
            {
                throw new RuntimeException('revocation must not run');
            }
        };

        $parts = explode('.', $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT']));
        $last = substr($parts[2], -1);
        $parts[2] = substr($parts[2], 0, -1) . ($last === 'A' ? 'B' : 'A');

        self::assertFalse($this->jwt->validateToken(implode('.', $parts)));
    }

    public function testPipelineRunsRevocationBeforeClaims(): void
    {
        $called = false;
        $this->jwt->revocationStore = new class ($called) implements \Omegaalfa\Jwtoken\RevocationStoreInterface {
            public function __construct(private bool &$called)
            {
            }

            public function isRevoked(string $jti): bool
            {
                $this->called = true;

                return false;
            }
        };

        self::assertFalse($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['exp' => time() - 11],
        )));
        self::assertTrue($called);
    }

    public function testPipelineConfigurationRemainsIsolatedAcrossClones(): void
    {
        $jti = str_repeat('c', 16);
        $token = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['jti' => $jti]);
        $this->jwt->revocationStore = new \Omegaalfa\Jwtoken\InMemoryRevocationStore([$jti]);
        $clone = clone $this->jwt;
        $clone->revocationStore = null;

        self::assertFalse($this->jwt->validateToken($token));
        self::assertTrue($clone->validateToken($token));
    }

    public function testUnknownKidDoesNotFallBackToDefaultHmacSecret(): void
    {
        $this->jwt->setHmacKeys(['known' => self::SECRET]);
        $token = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => 'missing']);

        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
    }

    public function testKidPathTraversalIsRejected(): void
    {
        foreach (['../../etc/passwd', '../private.pem'] as $kid) {
            $token = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT', 'kid' => $kid]);

            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }
    }

    public function testEmbeddedKeyParametersCannotForceAttackerControlledHmacKey(): void
    {
        $attackerSecret = 'attacker-controlled-secret-that-is-long-enough';

        foreach (['jwk', 'jku', 'x5u', 'x5c'] as $parameter) {
            $header = ['alg' => 'HS256', 'typ' => 'JWT', $parameter => ['attacker' => true]];
            $token = $this->createHmacToken($header, [], $attackerSecret);

            $this->assertFalse($this->jwt->validateToken($token));
        }
    }

    public function testExpiredTokenBeyondClockSkewIsRejected(): void
    {
        $this->jwt->setClockSkew(10);
        $token = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['exp' => time() - 11]);

        $this->assertFalse($this->jwt->validateToken($token));
    }

    public function testNotBeforeBeyondClockSkewIsRejected(): void
    {
        $this->jwt->setClockSkew(10);
        $token = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['nbf' => time() + 11]);

        $this->assertFalse($this->jwt->validateToken($token));
    }

    public function testIssuedAtOutsideAllowedWindowIsRejected(): void
    {
        $this->jwt->setClockSkew(10);
        $futureToken = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['iat' => time() + 11]);
        $this->assertFalse($this->jwt->validateToken($futureToken));

        $this->jwt->setMaxTokenAge(60);
        $oldToken = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['iat' => time() - 61]);
        $this->assertFalse($this->jwt->validateToken($oldToken));
    }

    public function testNonNumericTemporalClaimsAreRejected(): void
    {
        foreach (['exp', 'nbf', 'iat'] as $claim) {
            foreach (['not-a-timestamp', true] as $value) {
                $token = $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], [$claim => $value]);

                $this->assertFalse($this->jwt->validateToken($token));
            }
        }
    }

    public function testMaxTokenAgeRequiresIssuedAtWhenEnabled(): void
    {
        $this->jwt->setMaxTokenAge(60);
        $token = $this->createHmacTokenFromJson(
            '{"alg":"HS256","typ":"JWT"}',
            '{"exp":' . (time() + 120) . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}',
        );

        self::assertFalse($this->jwt->validateToken($token));
    }

    public function testExpirationCanBeRequiredIndependently(): void
    {
        $this->jwt->setRequireExpiration(true);
        $token = $this->createHmacTokenFromJson(
            '{"alg":"HS256","typ":"JWT"}',
            '{"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":"' . self::AUDIENCE . '"}',
        );

        self::assertFalse($this->jwt->validateToken($token));
    }

    public function testIssuerAndAudienceScopeAreEnforced(): void
    {
        $this->assertFalse($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['iss' => 'https://attacker.example'],
        )));

        $this->assertFalse($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['aud' => 'other-audience'],
        )));

        $this->assertFalse($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['aud' => null],
        )));

        $this->assertTrue($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['aud' => [self::AUDIENCE, 'secondary-audience']],
        )));

        $this->assertFalse($this->jwt->validateToken($this->createHmacTokenFromJson(
            '{"alg":"HS256","typ":"JWT"}',
            '{"sub":"user-123","exp":' . (time() + 120) . ',"iat":' . time() . ',"jti":"aaaaaaaaaaaaaaaa","iss":"' . self::ISSUER . '","aud":{"0":"' . self::AUDIENCE . '"}}',
        )));

        $this->assertFalse($this->jwt->validateToken($this->createHmacToken(
            ['alg' => 'HS256', 'typ' => 'JWT'],
            ['aud' => [self::AUDIENCE, 123]],
        )));
    }

    public function testSignatureBitFlipIsRejected(): void
    {
        $parts = explode('.', $this->jwt->createToken(['sub' => 'user-123']));
        $parts[2][0] = $parts[2][0] === 'A' ? 'B' : 'A';

        $this->assertFalse($this->jwt->validateToken(implode('.', $parts)));
    }

    public function testPayloadTamperingIsRejected(): void
    {
        $parts = explode('.', $this->jwt->createToken(['sub' => 'user-123']));
        $base64Payload = strtr($parts[1], '-_', '+/');
        $base64Payload .= str_repeat('=', (4 - strlen($base64Payload) % 4) % 4);
        $payload = base64_decode($base64Payload, true);
        $this->assertIsString($payload);
        $tamperedPayload = str_replace('user-123', 'admin-123', $payload);
        $this->assertNotSame($payload, $tamperedPayload);
        $parts[1] = $this->base64UrlEncode($tamperedPayload);

        $this->assertFalse($this->jwt->validateToken(implode('.', $parts)));
    }

    public function testMalformedStructureAndJsonUseGenericErrors(): void
    {
        $validToken = $this->jwt->createToken(['sub' => 'user-123']);
        $parts = explode('.', $validToken);

        foreach (['one.segment', $validToken . '.extra', ' ' . $validToken, $validToken . ' '] as $token) {
            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }

        $invalidHeader = $this->base64UrlEncode('{') . '.' . $parts[1] . '.' . $parts[2];
        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($invalidHeader));

        $invalidPayload = $parts[0] . '.' . $this->base64UrlEncode('{') . '.' . $parts[2];
        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($invalidPayload));
    }

    public function testClaimsSetRequiresObjectRootAndPreservesNestedArrays(): void
    {
        $this->jwt->expectedIssuer = null;
        $this->jwt->expectedAudience = null;

        foreach (['[]', '[1,{"nested":[true,null]}]', '"scalar"', '42', 'true', 'false', 'null'] as $payloadJson) {
            $token = $this->createHmacTokenFromJson(
                '{"alg":"HS256","typ":"JWT"}',
                $payloadJson,
            );

            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }

        foreach (['{}', '{"nested":[1,{"values":[true,null]}]}'] as $payloadJson) {
            $token = $this->createHmacTokenFromJson(
                '{"alg":"HS256","typ":"JWT"}',
                $payloadJson,
            );

            $this->assertTrue($this->jwt->validateToken($token));
        }

        $duplicateNestedProperty = $this->createHmacTokenFromJson(
            '{"alg":"HS256","typ":"JWT"}',
            '{"nested":{"claim":1,"claim":2}}',
        );
        $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($duplicateNestedProperty));
    }

    public function testDecodeTokenKeepsJsonExceptionForNonObjectPayload(): void
    {
        $token = $this->createHmacTokenFromJson(
            '{"alg":"HS256","typ":"JWT"}',
            '[]',
        );

        $this->expectException(JsonException::class);
        $this->jwt->decodeToken($token);
    }

    public function testCriticalHeadersAndNonCanonicalSegmentsUseGenericErrors(): void
    {
        foreach ([
            ['alg' => 'HS256', 'typ' => 'JWT', 'crit' => ['b64']],
            ['alg' => 'HS256', 'typ' => 'JWT', 'crit' => ['b64'], 'b64' => true],
            ['alg' => 'HS256', 'typ' => 'JWT', 'crit' => []],
        ] as $header) {
            $token = $this->createHmacToken($header);
            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken($token));
        }

        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

        foreach ([
            0 => $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT', 'crit' => []]),
            1 => $this->createHmacToken(['alg' => 'HS256', 'typ' => 'JWT'], ['padding' => 'a']),
            2 => $this->jwt->createToken(['sub' => 'user-123']),
        ] as $index => $token) {
            $validParts = explode('.', $token);
            $segment = $validParts[$index];
            $this->assertContains(strlen($segment) % 4, [2, 3]);
            $lastIndex = strpos($alphabet, substr($segment, -1));
            $this->assertNotFalse($lastIndex);
            $validParts[$index] = substr($segment, 0, -1) . $alphabet[$lastIndex | 1];

            $this->assertGenericValidationException(fn (): bool => $this->jwt->validateToken(implode('.', $validParts)));
        }
    }
}
