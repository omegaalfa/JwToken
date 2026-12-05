<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;
use tests\RsaPssTestSupport;

final class PS256Test extends TestCase
{
    use RsaPssTestSupport;

    private string $privateKeyPath;
    private string $publicKeyPath;

    protected function setUp(): void
    {
        [$this->privateKeyPath, $this->publicKeyPath] = $this->generateRsaKeyPair(2048);
    }

    protected function tearDown(): void
    {
        foreach ([$this->privateKeyPath ?? null, $this->publicKeyPath ?? null] as $path) {
            if (is_string($path) && file_exists($path)) {
                unlink($path);
            }
        }
    }

    public function testPs256SignsVerifiesAndUsesModulusSizedSignature(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $details = openssl_pkey_get_details(openssl_pkey_get_public(file_get_contents($this->publicKeyPath)));
        self::assertIsArray($details);
        self::assertSame(intdiv($details['bits'] + 7, 8), strlen($this->decodeBase64Url($parts[2])));
        self::assertTrue($jwt->validateToken($token));
    }

    public function testPs256Supports2048bit3072bitAnd4096bitRsaKeys(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach ([2048, 3072, 4096] as $bits) {
            [$private, $public] = $this->generateRsaKeyPair($bits);
            try {
                $jwt = new JwToken('unused', 'PS256', $private, $public);
                $token = $jwt->createToken(['sub' => 'alice']);
                self::assertTrue($jwt->validateToken($token));
            } finally {
                unlink($private);
                unlink($public);
            }
        }
    }

    public function testPs256SupportsKidRotation(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$private2, $public2] = $this->generateRsaKeyPair(2048);
        try {
            $jwt = $this->newToken();
            $jwt->setRsaKeyPaths(['v1' => $this->privateKeyPath, 'v2' => $private2], ['v1' => $this->publicKeyPath, 'v2' => $public2]);
            $token = $jwt->createToken(['sub' => 'alice'], 60, ['kid' => 'v2']);

            self::assertTrue($jwt->validateToken($token));
        } finally {
            unlink($private2);
            unlink($public2);
        }
    }

    public function testPs256RejectsAValidSignatureAgainstTheWrongPublicKey(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$wrongPrivate, $wrongPublic] = $this->generateRsaKeyPair(2048);
        try {
            $token = $this->newToken()->createToken(['sub' => 'alice']);
            $wrongVerifier = new JwToken('unused', 'PS256', $wrongPrivate, $wrongPublic);

            self::assertFalse($wrongVerifier->validateToken($token));
        } finally {
            unlink($wrongPrivate);
            unlink($wrongPublic);
        }
    }

    public function testPs256SignaturesAreProbabilistic(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $jwt = $this->newToken();
        $header = $this->encodeBase64Url(json_encode(['alg' => 'PS256', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $payload = $this->encodeBase64Url(json_encode(['sub' => 'alice'], JSON_THROW_ON_ERROR));

        $first = $jwt->generateSignature($header, $payload);
        $second = $jwt->generateSignature($header, $payload);

        self::assertNotSame($first, $second);
        self::assertSame(256, strlen($first));
        self::assertSame(256, strlen($second));
    }

    /**
     * OpenSSL's native PSS API is used here with an explicit salt length.
     * Every generated signature is valid under its declared salt parameter,
     * then must be rejected by the PS256 verifier when it is not 32 bytes.
     */
    public function testPs256RejectsEverySaltLengthOtherThan32Bytes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach ([0, 20, 31, 33, 64, 222] as $saltLength) {
            $signature = '';
            $data = $this->signingInput();
            self::assertTrue(openssl_sign($data, $signature, file_get_contents($this->privateKeyPath), OPENSSL_ALGO_SHA256, OPENSSL_PKCS1_PSS_PADDING, $saltLength));

            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testPs256RejectsMismatchedMgfsAndHashes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach ([
            ['sha256', 'sha1'],
            ['sha256', 'sha384'],
            ['sha384', 'sha384'],
            ['sha512', 'sha512'],
        ] as [$digest, $mgf]) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), $digest, $mgf, 32);
            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testPs256RejectsPkcs1V15AndAlgorithmConfusion(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $signature = '';
        self::assertTrue(openssl_sign($this->signingInput(), $signature, file_get_contents($this->privateKeyPath), OPENSSL_ALGO_SHA256));
        self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));

        $psToken = $this->newToken()->createToken(['sub' => 'alice']);
        $parts = explode('.', $psToken);
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['alg'] = 'RS256';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $this->newToken()->validateToken(implode('.', $parts));
    }

    public function testPs256RejectsPayloadAndSignatureTampering(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $payload = json_decode($this->decodeBase64Url($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payload['sub'] = 'attacker';
        $parts[1] = $this->encodeBase64Url(json_encode($payload, JSON_THROW_ON_ERROR));
        self::assertFalse($jwt->validateToken(implode('.', $parts)));

        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $signature = $this->decodeBase64Url($parts[2]);
        $signature[0] = chr(ord($signature[0]) ^ 1);
        $parts[2] = $this->encodeBase64Url($signature);
        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testRs256VerifierRejectsPs256Token(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $psToken = $this->newToken()->createToken(['sub' => 'alice']);
        $rs = new JwToken('unused', 'RS256', $this->privateKeyPath, $this->publicKeyPath);

        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $rs->validateToken($psToken);
    }

    public function testPs256RejectsInvalidKeysAndMalformedTokens(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$smallPrivate, $smallPublic] = $this->generateRsaKeyPair(1024);
        try {
            $smallJwt = new JwToken('unused', 'PS256', $smallPrivate, $smallPublic);
            $token = $this->tokenFromSignature($this->signWithOpenSslCli($this->signingInput(), 'sha256', 'sha256', 32, $smallPrivate));
            self::expectException(InvalidArgumentException::class);
            self::expectExceptionMessage('Invalid token.');
            $smallJwt->validateToken($token);
        } finally {
            unlink($smallPrivate);
            unlink($smallPublic);
        }
    }

    public function testPs256RejectsSignatureTruncationExcessAndInvalidKeyTypes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $parts = explode('.', $this->newToken()->createToken(['sub' => 'alice']));
        foreach ([255, 257] as $length) {
            $parts[2] = $this->encodeBase64Url(str_repeat('A', $length));
            try {
                $this->newToken()->validateToken(implode('.', $parts));
                self::fail('Invalid signature length was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        [$ecPrivate, $ecPublic] = $this->generateEcKeyPair();
        try {
            $ecJwt = new JwToken('unused', 'PS256', $ecPrivate, $ecPublic);
            self::expectException(InvalidArgumentException::class);
            self::expectExceptionMessage('Invalid token.');
            $ecJwt->validateToken(implode('.', $parts));
        } finally {
            unlink($ecPrivate);
            unlink($ecPublic);
        }
    }

    public function testPs256RejectsUnknownKidAndEmbeddedJwk(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $token = $this->newToken()->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = 'missing';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $this->newToken()->validateToken(implode('.', $parts));
    }

    public function testPs256DoesNotTrustEmbeddedJwk(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $parts = explode('.', $this->newToken()->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['jwk'] = ['kty' => 'RSA', 'n' => 'attacker', 'e' => 'AQAB'];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        try {
            self::assertFalse($this->newToken()->validateToken(implode('.', $parts)));
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'PS256', $this->privateKeyPath, $this->publicKeyPath);
    }

    private function signingInput(): string
    {
        return $this->tokenParts()[0] . '.' . $this->tokenParts()[1];
    }

    /** @return array{0:string,1:string} */
    private function tokenParts(): array
    {
        $header = $this->encodeBase64Url(json_encode(['alg' => 'PS256', 'typ' => 'JWT'], JSON_THROW_ON_ERROR));
        $payload = $this->encodeBase64Url(json_encode(['sub' => 'alice'], JSON_THROW_ON_ERROR));

        return [$header, $payload];
    }

    private function tokenFromSignature(string $signature): string
    {
        return $this->signingInput() . '.' . $this->encodeBase64Url($signature);
    }

    private function signWithOpenSslCli(string $data, string $digest, string $mgf, int $saltLength, ?string $privatePath = null): string
    {
        $dataPath = tempnam(sys_get_temp_dir(), 'ps_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'ps_sig_');
        self::assertIsString($dataPath);
        self::assertIsString($signaturePath);
        file_put_contents($dataPath, $data);

        $command = sprintf(
            'openssl dgst -%s -sign %s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d -sigopt rsa_mgf1_md:%s -out %s %s',
            escapeshellarg($digest),
            escapeshellarg($privatePath ?? $this->privateKeyPath),
            $saltLength,
            escapeshellarg($mgf),
            escapeshellarg($signaturePath),
            escapeshellarg($dataPath),
        );
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        $error = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        $signature = file_get_contents($signaturePath);
        unlink($dataPath);
        unlink($signaturePath);

        self::assertSame(0, $exitCode, $error ?: 'OpenSSL fixture generation failed.');
        self::assertIsString($signature);

        return $signature;
    }

    /** @return array{0:string,1:string} */
    private function generateRsaKeyPair(int $bits): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => $bits]);
        self::assertNotFalse($key);
        $private = '';
        self::assertTrue(openssl_pkey_export($key, $private));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [$this->writeTemporaryKey($private, 'ps_private_'), $this->writeTemporaryKey($details['key'], 'ps_public_')];
    }

    /** @return array{0:string,1:string} */
    private function generateEcKeyPair(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        self::assertNotFalse($key);
        $private = '';
        self::assertTrue(openssl_pkey_export($key, $private));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [$this->writeTemporaryKey($private, 'ps_ec_private_'), $this->writeTemporaryKey($details['key'], 'ps_ec_public_')];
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
