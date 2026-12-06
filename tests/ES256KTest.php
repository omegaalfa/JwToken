<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\InMemoryRevocationStore;
use Omegaalfa\Jwtoken\JwToken;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\EcStrategy;
use PHPUnit\Framework\TestCase;

final class ES256KTest extends TestCase
{
    private const string SECP256K1_ORDER_HEX = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141';
    private const string SECP256K1_HALF_ORDER_HEX = '7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0';

    private string $privateKeyPath = '';
    private string $publicKeyPath = '';
    private bool $backendSupportsSecp256k1 = false;
    /** @var list<string> */
    private array $temporaryFiles = [];

    protected function setUp(): void
    {
        if (!function_exists('openssl_get_curve_names') || !function_exists('openssl_pkey_new')) {
            return;
        }

        $key = @openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'secp256k1',
        ]);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            return;
        }

        $details = openssl_pkey_get_details($key);
        if (($details['ec']['curve_name'] ?? null) !== 'secp256k1') {
            return;
        }

        $privatePem = '';
        self::assertTrue(openssl_pkey_export($key, $privatePem));
        self::assertIsString($details['key'] ?? null);
        $this->privateKeyPath = $this->writeTemporaryFile($privatePem, 'es256k_private_');
        $this->publicKeyPath = $this->writeTemporaryFile($details['key'], 'es256k_public_');
        $this->backendSupportsSecp256k1 = true;
    }

    protected function tearDown(): void
    {
        foreach ($this->temporaryFiles as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    public function testOpenSslBackendAvailabilityIsExplicit(): void
    {
        if ($this->backendSupportsSecp256k1) {
            self::assertTrue($this->newToken()->validateToken($this->newToken()->createToken(['sub' => 'alice'])));

            return;
        }

        try {
            new JwToken('unused', 'ES256K');
            self::fail('ES256K was selected although OpenSSL cannot provide secp256k1.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('ES256K requires an OpenSSL backend with secp256k1 support.', $exception->getMessage());
        }
    }

    public function testUnavailableOpenSslProviderProducesExplicitEs256KError(): void
    {
        if (OPENSSL_VERSION_NUMBER < 0x30000000) {
            self::markTestSkipped('The provider isolation fixture requires OpenSSL 3.');
        }

        $config = $this->writeTemporaryFile(
            "openssl_conf = openssl_init\n\n[openssl_init]\nproviders = providers\n\n[providers]\nbase = base_provider\n\n[base_provider]\nactivate = 1\n",
            'es256k_openssl_config_',
        );
        $autoload = dirname(__DIR__) . '/vendor/autoload.php';
        $script = sprintf(
            'require %s; try { new \\Omegaalfa\\Jwtoken\\JwToken("unused", "ES256K"); exit(2); } catch (\\InvalidArgumentException $e) { echo $e->getMessage(); exit($e->getMessage() === "ES256K requires an OpenSSL backend with secp256k1 support." ? 0 : 3); }',
            var_export($autoload, true),
        );
        $process = proc_open(
            [PHP_BINARY, '-r', $script],
            [1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            null,
            ['OPENSSL_CONF' => $config],
        );
        self::assertIsResource($process);
        $output = stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        self::assertSame(0, proc_close($process), $error);
        self::assertSame('ES256K requires an OpenSSL backend with secp256k1 support.', $output);
    }

    public function testSignVerifyAndCanonicalJoseSignatureShape(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        [$header, , $signatureSegment] = explode('.', $token);
        $headerObject = json_decode($this->decodeBase64Url($header), true, 512, JSON_THROW_ON_ERROR);
        $signature = $this->decodeBase64Url($signatureSegment);

        self::assertSame('ES256K', $headerObject['alg'] ?? null);
        self::assertSame(64, strlen($signature));
        self::assertSame(86, strlen($signatureSegment));
        self::assertMatchesRegularExpression('/^[A-Za-z0-9_-]{86}$/D', $signatureSegment);
        self::assertTrue($jwt->validateToken($token));
    }

    public function testInteroperatesWithIndependentOpenSslCliSigningAndVerification(): void
    {
        $this->requireSecp256k1();

        $token = $this->newToken()->createToken(['sub' => 'alice']);
        [$header, $payload, $signatureSegment] = explode('.', $token);
        $derSignature = $this->joseToDerFixture($this->decodeBase64Url($signatureSegment));
        self::assertSame(0, $this->verifyWithOpenSslCli($header . '.' . $payload, $derSignature));

        $header = $this->encodeBase64Url(json_encode(['alg' => 'ES256K', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $payload = $this->encodeBase64Url(json_encode($this->validClaims(), JSON_THROW_ON_ERROR));
        $independentDerSignature = $this->signWithOpenSslCli($header . '.' . $payload, 'sha256');
        $joseSignature = $this->derToJoseFixture($independentDerSignature);

        self::assertSame(64, strlen($joseSignature));
        self::assertTrue($this->newToken()->validateToken($header . '.' . $payload . '.' . $this->encodeBase64Url($joseSignature)));
    }

    public function testSupportsKidBasedEcKeyRotation(): void
    {
        $this->requireSecp256k1();
        [$privateV2, $publicV2] = $this->generateEcKeyPair('secp256k1');
        $jwt = $this->newToken();
        $jwt->setEcKeyPaths(
            ['v1' => $this->privateKeyPath, 'v2' => $privateV2],
            ['v1' => $this->publicKeyPath, 'v2' => $publicV2],
        );

        $token = $jwt->createToken(['sub' => 'alice'], 60, ['kid' => 'v2']);

        self::assertTrue($jwt->validateToken($token));
    }

    public function testEs256KRejectsP256AndOtherCurvesIncludingOther256BitCurves(): void
    {
        $this->requireSecp256k1();
        $curves = ['prime256v1', 'secp384r1', 'secp521r1'];
        foreach (['brainpoolP256r1', 'SM2'] as $candidate) {
            if (in_array($candidate, openssl_get_curve_names(), true)) {
                $curves[] = $candidate;
            }
        }

        foreach ($curves as $curve) {
            $pair = $this->tryGenerateEcKeyPair($curve);
            if ($pair === null) {
                continue;
            }

            [$private, $public] = $pair;
            $this->assertInvalidCreation(new JwToken('unused', 'ES256K', $private, $public));
        }
    }

    public function testExistingEsAlgorithmsRejectSecp256k1Keys(): void
    {
        $this->requireSecp256k1();
        foreach (['ES256', 'ES384', 'ES512'] as $algorithm) {
            $this->assertInvalidCreation(new JwToken('unused', $algorithm, $this->privateKeyPath, $this->publicKeyPath));
        }
    }

    public function testEs256KRejectsRsaEd25519AndMismatchedKeys(): void
    {
        $this->requireSecp256k1();
        [$rsaPrivate, $rsaPublic] = $this->generateRsaKeyPair();
        $this->assertInvalidCreation(new JwToken('unused', 'ES256K', $rsaPrivate, $rsaPublic));

        if (extension_loaded('sodium')) {
            $edPair = sodium_crypto_sign_keypair();
            $edPrivate = $this->writeTemporaryFile(sodium_crypto_sign_secretkey($edPair), 'es256k_ed_private_');
            $edPublic = $this->writeTemporaryFile(sodium_crypto_sign_publickey($edPair), 'es256k_ed_public_');
            $this->assertInvalidCreation(new JwToken('unused', 'ES256K', $edPrivate, $edPublic));
        }

        [$otherPrivate, ] = $this->generateEcKeyPair('secp256k1');
        $wrongPair = new JwToken('unused', 'ES256K', $otherPrivate, $this->publicKeyPath);
        self::assertFalse($wrongPair->validateToken($wrongPair->createToken(['sub' => 'alice'])));
    }

    public function testEs256KRejectsHashSubstitutionAndTampering(): void
    {
        $this->requireSecp256k1();
        $header = $this->encodeBase64Url(json_encode(['alg' => 'ES256K', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $payload = $this->encodeBase64Url(json_encode($this->validClaims(), JSON_THROW_ON_ERROR));

        foreach (['sha384', 'sha512'] as $digest) {
            $der = $this->signWithOpenSslCli($header . '.' . $payload, $digest);
            $signature = $this->encodeBase64Url($this->derToJoseFixture($der));
            self::assertFalse($this->newToken()->validateToken($header . '.' . $payload . '.' . $signature));
        }

        $token = $this->newToken()->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $parts[2][5] = $parts[2][5] === 'A' ? 'B' : 'A';
        self::assertFalse($this->newToken()->validateToken(implode('.', $parts)));

        $parts = explode('.', $token);
        $payloadObject = json_decode($this->decodeBase64Url($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payloadObject['sub'] = 'mallory';
        $parts[1] = $this->encodeBase64Url(json_encode($payloadObject, JSON_THROW_ON_ERROR));
        self::assertFalse($this->newToken()->validateToken(implode('.', $parts)));
    }

    public function testReceivedAlgorithmMustBeExactAndRejectsNone(): void
    {
        $this->requireSecp256k1();
        foreach (['es256k', 'ES256', 'none', 'NONE'] as $algorithm) {
            $this->assertInvalidToken($this->signedToken(
                ['alg' => $algorithm, 'typ' => 'JWT'],
                $this->validClaims(),
                $this->privateKeyPath,
            ), $this->newToken());
        }

        $this->assertInvalidToken(
            $this->signedToken(['alg' => 'ES256K', 'typ' => 'JWT'], $this->validClaims(), $this->privateKeyPath, true),
            $this->newToken(),
        );
    }

    public function testRejectsInvalidKidAndPathTraversalWithoutFallback(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $jwt->setEcKeyPaths(['primary' => $this->privateKeyPath], ['primary' => $this->publicKeyPath]);

        foreach (['missing', '../../etc/passwd', '../private.pem'] as $kid) {
            $token = $this->signedToken(
                ['alg' => 'ES256K', 'typ' => 'JWT', 'kid' => $kid],
                $this->validClaims(),
                $this->privateKeyPath,
            );
            $this->assertInvalidToken($token, $jwt);
        }
    }

    public function testEmbeddedKeyAndRemoteKeyHeadersCannotSelectAttackerKey(): void
    {
        $this->requireSecp256k1();
        [$attackerPrivate, ] = $this->generateEcKeyPair('secp256k1');
        $attackerKey = openssl_pkey_get_private(file_get_contents($attackerPrivate));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $attackerKey);
        $details = openssl_pkey_get_details($attackerKey);
        self::assertIsArray($details);
        $ec = $details['ec'] ?? [];
        $jwk = [
            'kty' => 'EC',
            'crv' => 'secp256k1',
            'x' => $this->encodeBase64Url($ec['x']),
            'y' => $this->encodeBase64Url($ec['y']),
        ];

        foreach ([
            ['jwk' => $jwk],
            ['jku' => 'https://attacker.invalid/jwks.json'],
            ['x5u' => 'https://attacker.invalid/cert.pem'],
            ['x5c' => ['attacker-certificate']],
        ] as $untrustedHeader) {
            $header = ['alg' => 'ES256K', 'typ' => 'JWT'] + $untrustedHeader;
            $token = $this->signedToken($header, $this->validClaims(), $attackerPrivate);
            self::assertFalse($this->newToken()->validateToken($token));
        }
    }

    public function testDuplicateHeaderPropertiesAreRejected(): void
    {
        $this->requireSecp256k1();
        $header = '{"alg":"ES256K","alg":"ES256K","typ":"JWT"}';
        $payload = json_encode($this->validClaims(), JSON_THROW_ON_ERROR);
        $token = $this->signedCompactJson($header, $payload, $this->privateKeyPath);

        $this->assertInvalidToken($token, $this->newToken());
    }

    public function testRejectsNoncanonicalBase64UrlAndWrongJoseLengths(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $lastIndex = strlen($parts[2]) - 1;
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        $lastValue = strpos($alphabet, $parts[2][$lastIndex]);
        self::assertIsInt($lastValue);
        $parts[2][$lastIndex] = $alphabet[($lastValue & 0b110000) | (($lastValue + 1) & 0b001111)];
        $this->assertInvalidToken(implode('.', $parts), $jwt);

        foreach ([63, 65] as $length) {
            $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
            $parts[2] = $this->encodeBase64Url(str_repeat("\x01", $length));
            $this->assertInvalidToken(implode('.', $parts), $jwt);
        }
    }

    public function testSecp256kOrderAndRAndSBoundariesAreStrict(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');
        $order = hex2bin(self::SECP256K1_ORDER_HEX);
        self::assertIsString($order);
        self::assertSame(32, strlen($order));

        $one = str_repeat("\0", 31) . "\x01";
        $orderMinusOne = $this->subtractBinary($order, $one);
        $orderPlusOne = $this->incrementBinary($order);
        $maximum = str_repeat("\xFF", 32);

        foreach ([$one, $orderMinusOne] as $component) {
            foreach ([$component . $one, $one . $component] as $signature) {
                self::assertSame($signature, $fromDer($toDer($signature)));
            }
        }

        foreach ([str_repeat("\0", 32), $order, $orderPlusOne, $maximum] as $invalidComponent) {
            foreach ([$invalidComponent . $one, $one . $invalidComponent] as $signature) {
                $this->assertInvalidPrivateCall($toDer, $jwt, $signature);
            }
        }

        $this->assertInvalidPrivateCall($toDer, $jwt, str_repeat("\x01", 63));
        $this->assertInvalidPrivateCall($toDer, $jwt, str_repeat("\x01", 65));
    }

    public function testInRangeComponentsMayBeStructurallyValidButCryptographicallyInvalid(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $one = str_repeat("\0", 31) . "\x01";
        $signature = $this->encodeBase64Url($one . $one);
        $header = $this->encodeBase64Url(json_encode(['alg' => 'ES256K', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $payload = $this->encodeBase64Url(json_encode($this->validClaims(), JSON_THROW_ON_ERROR));

        self::assertIsString($toDer($one . $one));
        self::assertFalse($jwt->validateToken($header . '.' . $payload . '.' . $signature));
    }

    public function testDerJoseConversionIsCanonicalAndRejectsMalformedDer(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');
        $one = str_repeat("\0", 31) . "\x01";
        $highBit = "\x80" . str_repeat("\x01", 31);

        foreach ([$one . $one, $highBit . $highBit] as $signature) {
            self::assertSame($signature, $fromDer($toDer($signature)));
        }

        $malformedDer = [
            '',
            "\x30\x06\x02\x01\0\x02\x01\x01", // zero integer
            "\x30\x07\x02\x02\0\x01\x02\x01\x01", // redundant padding
            "\x30\x07\x02\x02\x80\x01\x02\x01\x01", // negative integer
            "\x30\x04\x02\x00\x02\x00", // empty integers
            "\x30\x80\x02\x01\x01\x02\x01\x01\0\0", // indefinite length
            "\x30\x81\x06\x02\x01\x01\x02\x01\x01", // noncanonical long length
            "\x30\x06\x02\x01\x01\x02\x01\x01\0", // trailing byte
            "\x30\x05\x02\x01\x01\x02\x01\x01", // inconsistent sequence length
            "\x30\x06\x02\x01\x01\x02\x01", // truncated S
        ];

        foreach ($malformedDer as $der) {
            $this->assertInvalidPrivateCall($fromDer, $jwt, $der);
        }
    }

    public function testHighAndLowSMalleabilityDoesNotBypassJtiRevocation(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice', 'jti' => 'revoked-es256k-token-01']);
        [$header, $payload, $signatureSegment] = explode('.', $token);
        $signature = $this->decodeBase64Url($signatureSegment);
        $r = substr($signature, 0, 32);
        $s = substr($signature, 32, 32);
        $order = hex2bin(self::SECP256K1_ORDER_HEX);
        $halfOrder = hex2bin(self::SECP256K1_HALF_ORDER_HEX);
        self::assertIsString($order);
        self::assertIsString($halfOrder);
        $otherS = $this->subtractBinary($order, $s);
        $highS = strcmp($s, $halfOrder) > 0 ? $s : $otherS;
        $lowS = $highS === $s ? $otherS : $s;
        $highToken = $header . '.' . $payload . '.' . $this->encodeBase64Url($r . $highS);
        $lowToken = $header . '.' . $payload . '.' . $this->encodeBase64Url($r . $lowS);

        self::assertTrue($jwt->validateToken($highToken));
        self::assertTrue($jwt->validateToken($lowToken));

        $jwt->revocationStore = new InMemoryRevocationStore(['revoked-es256k-token-01']);
        $jwt->setRequireJtiForRevocation(true);
        self::assertFalse($jwt->validateToken($highToken));
        self::assertFalse($jwt->validateToken($lowToken));
    }

    public function testExpectedSubjectAndRevocationBackendFailClosedForEs256K(): void
    {
        $this->requireSecp256k1();
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $jwt->expectedSubject = 'mallory';
        self::assertFalse($jwt->validateToken($token));

        $jwt->expectedSubject = null;
        $jwt->revocationStore = new class () implements \Omegaalfa\Jwtoken\RevocationStoreInterface {
            public function isRevoked(string $jti): bool
            {
                throw new RuntimeException('Backend diagnostic must not escape validation.');
            }
        };
        $this->assertInvalidToken($token, $jwt);
    }

    /** @return array{0:string,1:string} */
    private function generateEcKeyPair(string $curve): array
    {
        $pair = $this->tryGenerateEcKeyPair($curve);
        self::assertNotNull($pair, 'OpenSSL could not generate an EC key on ' . $curve . '.');

        return $pair;
    }

    /** @return array{0:string,1:string}|null */
    private function tryGenerateEcKeyPair(string $curve): ?array
    {
        $key = @openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
        if (!$key instanceof OpenSSLAsymmetricKey) {
            return null;
        }

        $privatePem = '';
        if (!openssl_pkey_export($key, $privatePem)) {
            return null;
        }
        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || !is_string($details['key'] ?? null)) {
            return null;
        }

        return [
            $this->writeTemporaryFile($privatePem, 'es256k_private_'),
            $this->writeTemporaryFile($details['key'], 'es256k_public_'),
        ];
    }

    /** @return array{0:string,1:string} */
    private function generateRsaKeyPair(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $privatePem = '';
        self::assertTrue(openssl_pkey_export($key, $privatePem));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [
            $this->writeTemporaryFile($privatePem, 'es256k_rsa_private_'),
            $this->writeTemporaryFile($details['key'], 'es256k_rsa_public_'),
        ];
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'ES256K', $this->privateKeyPath, $this->publicKeyPath);
    }

    /** @return array{sub:string,iat:int,exp:int,jti:string} */
    private function validClaims(): array
    {
        return ['sub' => 'alice', 'iat' => time(), 'exp' => time() + 3600, 'jti' => bin2hex(random_bytes(16))];
    }

    /** @param array<string, mixed> $header
     *  @param array<string, mixed> $claims
     */
    private function signedToken(array $header, array $claims, string $privateKeyPath, bool $emptySignature = false): string
    {
        $headerJson = json_encode($header, JSON_THROW_ON_ERROR);
        $payloadJson = json_encode($claims, JSON_THROW_ON_ERROR);

        return $this->signedCompactJson($headerJson, $payloadJson, $privateKeyPath, $emptySignature);
    }

    private function signedCompactJson(string $headerJson, string $payloadJson, string $privateKeyPath, bool $emptySignature = false): string
    {
        $header = $this->encodeBase64Url($headerJson);
        $payload = $this->encodeBase64Url($payloadJson);
        if ($emptySignature) {
            return $header . '.' . $payload . '.';
        }

        $privateKey = openssl_pkey_get_private(file_get_contents($privateKeyPath));
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $privateKey);
        self::assertTrue(openssl_sign($header . '.' . $payload, $derSignature, $privateKey, OPENSSL_ALGO_SHA256));

        return $header . '.' . $payload . '.' . $this->encodeBase64Url($this->derToJoseFixture($derSignature));
    }

    private function signWithOpenSslCli(string $data, string $digest): string
    {
        return $this->runOpenSslCli($data, $this->privateKeyPath, $digest, true);
    }

    private function verifyWithOpenSslCli(string $data, string $derSignature): int
    {
        $dataPath = $this->writeTemporaryFile($data, 'es256k_data_');
        $signaturePath = $this->writeTemporaryFile($derSignature, 'es256k_signature_');
        $command = sprintf(
            'openssl dgst -sha256 -verify %s -signature %s %s',
            escapeshellarg($this->publicKeyPath),
            escapeshellarg($signaturePath),
            escapeshellarg($dataPath),
        );
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        $exitCode = proc_close($process);
        self::assertSame('', $error);

        return $exitCode;
    }

    private function runOpenSslCli(string $data, string $keyPath, string $digest, bool $sign): string
    {
        $dataPath = $this->writeTemporaryFile($data, 'es256k_data_');
        $signaturePath = $this->writeTemporaryFile('', 'es256k_signature_');
        $command = $sign
            ? sprintf('openssl dgst -%s -sign %s -out %s %s', escapeshellarg($digest), escapeshellarg($keyPath), escapeshellarg($signaturePath), escapeshellarg($dataPath))
            : '';
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process, 'OpenSSL CLI is required for the independent interoperability fixture.');
        stream_get_contents($pipes[1]);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        self::assertSame(0, $exitCode, $error ?: 'OpenSSL CLI signing failed.');
        $signature = file_get_contents($signaturePath);
        self::assertIsString($signature);

        return $signature;
    }

    private function derToJoseFixture(string $der): string
    {
        $offset = 0;
        self::assertSame("\x30", $der[$offset++] ?? '');
        $sequenceLength = $this->readShortDerLength($der, $offset);
        self::assertSame(strlen($der) - $offset, $sequenceLength);
        $components = [];
        for ($index = 0; $index < 2; ++$index) {
            self::assertSame("\x02", $der[$offset++] ?? '');
            $length = $this->readShortDerLength($der, $offset);
            $component = substr($der, $offset, $length);
            $offset += $length;
            if (str_starts_with($component, "\0")) {
                $component = substr($component, 1);
            }
            $components[] = str_pad($component, 32, "\0", STR_PAD_LEFT);
        }
        self::assertSame(strlen($der), $offset);
        self::assertSame(32, strlen($components[0]));
        self::assertSame(32, strlen($components[1]));

        return $components[0] . $components[1];
    }

    private function joseToDerFixture(string $signature): string
    {
        self::assertSame(64, strlen($signature));
        $integers = [];
        foreach ([substr($signature, 0, 32), substr($signature, 32, 32)] as $component) {
            $component = ltrim($component, "\0");
            if ($component === '') {
                $component = "\0";
            }
            if ((ord($component[0]) & 0x80) !== 0) {
                $component = "\0" . $component;
            }
            $integers[] = "\x02" . $this->encodeShortDerLength(strlen($component)) . $component;
        }
        $body = implode('', $integers);

        return "\x30" . $this->encodeShortDerLength(strlen($body)) . $body;
    }

    private function readShortDerLength(string $der, int &$offset): int
    {
        $length = ord($der[$offset++]);
        if (($length & 0x80) !== 0) {
            $count = $length & 0x7f;
            self::assertSame(1, $count);
            $length = ord($der[$offset++]);
        }

        return $length;
    }

    private function encodeShortDerLength(int $length): string
    {
        return $length < 0x80 ? chr($length) : "\x81" . chr($length);
    }

    private function writeTemporaryFile(string $contents, string $prefix): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        self::assertIsString($path);
        file_put_contents($path, $contents);
        $this->temporaryFiles[] = $path;

        return $path;
    }

    private function assertInvalidCreation(JwToken $jwt): void
    {
        try {
            $jwt->createToken(['sub' => 'alice']);
            self::fail('An incompatible key was accepted for ES256K.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function assertInvalidToken(string $token, JwToken $jwt): void
    {
        try {
            $jwt->validateToken($token);
            self::fail('An invalid ES256K token was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    /** @return Closure(string): string */
    private function privateMethod(JwToken $jwt, string $method): Closure
    {
        $strategy = new EcStrategy();
        $parameters = $strategy->parameters(AlgorithmRegistry::resolve('ES256K'));

        return match ($method) {
            'derToJoseSignature' => static fn (string $value): string => $strategy->derToJoseSignature($value, $parameters),
            'joseToDerSignature' => static fn (string $value): string => $strategy->joseToDerSignature($value, $parameters),
            default => throw new InvalidArgumentException('Unknown EC conversion.'),
        };
    }

    private function assertInvalidPrivateCall(Closure $method, JwToken $jwt, string $input): void
    {
        try {
            $method($input);
            self::fail('Malformed ECDSA material was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function requireSecp256k1(): void
    {
        if (!$this->backendSupportsSecp256k1) {
            self::markTestSkipped('OpenSSL does not provide secp256k1 in this environment.');
        }
    }

    private function subtractBinary(string $left, string $right): string
    {
        self::assertSame(strlen($left), strlen($right));
        $result = '';
        $borrow = 0;
        for ($index = strlen($left) - 1; $index >= 0; --$index) {
            $value = ord($left[$index]) - ord($right[$index]) - $borrow;
            $borrow = $value < 0 ? 1 : 0;
            $result = chr($value & 0xff) . $result;
        }
        self::assertSame(0, $borrow);

        return $result;
    }

    private function incrementBinary(string $value): string
    {
        for ($index = strlen($value) - 1; $index >= 0; --$index) {
            if (ord($value[$index]) < 0xff) {
                $value[$index] = chr(ord($value[$index]) + 1);

                return $value;
            }
            $value[$index] = "\0";
        }

        self::fail('Binary integer overflow.');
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
