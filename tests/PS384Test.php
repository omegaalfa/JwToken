<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;
use tests\RsaPssTestSupport;

final class PS384Test extends TestCase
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

    public function testPs384SignsVerifiesAndUsesModulusSizedSignature(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $publicKey = openssl_pkey_get_public(file_get_contents($this->publicKeyPath));
        self::assertNotFalse($publicKey);
        $details = openssl_pkey_get_details($publicKey);
        self::assertIsArray($details);

        self::assertSame(intdiv($details['bits'] + 7, 8), strlen($this->decodeBase64Url($parts[2])));
        self::assertTrue($jwt->validateToken($token));
    }

    public function testPs384Supports2048bit3072bitAnd4096bitRsaKeys(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach ([2048, 3072, 4096] as $bits) {
            [$private, $public] = $this->generateRsaKeyPair($bits);
            try {
                $jwt = new JwToken('unused', 'PS384', $private, $public);
                self::assertTrue($jwt->validateToken($jwt->createToken(['sub' => 'alice'])));
            } finally {
                unlink($private);
                unlink($public);
            }
        }
    }

    public function testPs384SupportsKidRotation(): void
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

    public function testPs384UsesSha384Mgf1Sha384And48ByteSalt(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha384', 'sha384', 48);

        self::assertTrue($this->newToken()->validateToken($this->tokenFromSignature($signature)));
    }

    public function testPs384SignatureIsProbabilisticAndCanBeVerifiedExternally(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $jwt = $this->newToken();
        $first = $jwt->generateSignature(...$this->tokenParts());
        $second = $jwt->generateSignature(...$this->tokenParts());

        self::assertNotSame($first, $second);
        self::assertSame(256, strlen($first));
        self::assertTrue($this->verifyWithOpenSslCli($this->signingInput(), $first, 'sha384', 'sha384', 48));
    }

    public function testPs384RejectsEverySaltLengthOtherThan48Bytes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach ([0, 20, 32, 47, 49, 64, 206] as $saltLength) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha384', 'sha384', $saltLength);

            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testPs384RejectsMismatchedMgfs(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach (['sha1', 'sha256', 'sha512'] as $mgf) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha384', $mgf, 48);

            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testPs384RejectsMismatchedHashes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach (['sha256', 'sha512'] as $digest) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), $digest, $digest, 48);

            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testPs384RejectsPkcs1V15AndAlgorithmConfusion(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $signature = '';
        self::assertTrue(openssl_sign($this->signingInput(), $signature, file_get_contents($this->privateKeyPath), OPENSSL_ALGO_SHA384));
        self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));

        $ps384 = $this->newToken()->createToken(['sub' => 'alice']);
        $parts = explode('.', $ps384);
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['alg'] = 'RS384';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $this->assertInvalidToken($this->newToken(), implode('.', $parts));
    }

    public function testPs384RejectsPs256Rs384AndRs256SignaturesOnExactSigningInputs(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $ps256 = new JwToken('unused', 'PS256', $this->privateKeyPath, $this->publicKeyPath);
        $ps256Signature = $ps256->generateSignature(...$this->tokenParts());
        self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($ps256Signature)));

        $rs384Signature = '';
        $rs384Input = $this->signingInput('RS384');
        self::assertTrue(openssl_sign($rs384Input, $rs384Signature, file_get_contents($this->privateKeyPath), OPENSSL_ALGO_SHA384));
        $this->assertInvalidToken($this->newToken(), $this->tokenFromSignature($rs384Signature, 'RS384'));

        $rs256Signature = '';
        $rs256Input = $this->signingInput('RS256');
        self::assertTrue(openssl_sign($rs256Input, $rs256Signature, file_get_contents($this->privateKeyPath), OPENSSL_ALGO_SHA256));
        $this->assertInvalidToken($this->newToken(), $this->tokenFromSignature($rs256Signature, 'RS256'));

        $ps384Signature = $this->newToken()->generateSignature(...$this->tokenParts());
        self::assertFalse((new JwToken('unused', 'PS256', $this->privateKeyPath, $this->publicKeyPath))->validateToken($this->tokenFromSignature($ps384Signature, 'PS256')));
    }

    public function testPs384RejectsWrongKeyPayloadAndSignatureTampering(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$wrongPrivate, $wrongPublic] = $this->generateRsaKeyPair(2048);
        try {
            $token = $this->newToken()->createToken(['sub' => 'alice']);
            self::assertFalse((new JwToken('unused', 'PS384', $wrongPrivate, $wrongPublic))->validateToken($token));
        } finally {
            unlink($wrongPrivate);
            unlink($wrongPublic);
        }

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

    public function testPs384RejectsInvalidSignatureSizesKeysKidAndEmbeddedJwk(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $parts = explode('.', $this->newToken()->createToken(['sub' => 'alice']));
        foreach ([255, 257] as $length) {
            $parts[2] = $this->encodeBase64Url(str_repeat('A', $length));
            $this->assertInvalidToken($this->newToken(), implode('.', $parts));
        }

        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = '../../etc/passwd';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $this->assertInvalidToken($this->newToken(), implode('.', $parts));

        $header['kid'] = 'missing';
        $header['jwk'] = ['kty' => 'RSA', 'n' => 'attacker', 'e' => 'AQAB'];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $this->assertInvalidToken($this->newToken(), implode('.', $parts));
    }

    public function testPs384RejectsSmallEcAndEd25519Keys(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$ecPrivate, $ecPublic] = $this->generateEcKeyPair();
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'PS384', $ecPrivate, $ecPublic));
        } finally {
            unlink($ecPrivate);
            unlink($ecPublic);
        }

        $keyPair = sodium_crypto_sign_keypair();
        $edPrivate = $this->writeTemporaryKey(sodium_crypto_sign_secretkey($keyPair), 'ps384_ed_private_');
        $edPublic = $this->writeTemporaryKey(sodium_crypto_sign_publickey($keyPair), 'ps384_ed_public_');
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'PS384', $edPrivate, $edPublic));
        } finally {
            unlink($edPrivate);
            unlink($edPublic);
        }
    }

    public function testPs384RejectsRsaKeysBelow2048Bits(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$private, $public] = $this->generateRsaKeyPair(1024);
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'PS384', $private, $public));
        } finally {
            unlink($private);
            unlink($public);
        }
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'PS384', $this->privateKeyPath, $this->publicKeyPath);
    }

    /** @return array{0:string,1:string} */
    private function tokenParts(string $algorithm = 'PS384'): array
    {
        return [
            $this->encodeBase64Url(json_encode(['alg' => $algorithm, 'typ' => 'JWT'], JSON_THROW_ON_ERROR)),
            $this->encodeBase64Url(json_encode(['sub' => 'alice'], JSON_THROW_ON_ERROR)),
        ];
    }

    private function signingInput(string $algorithm = 'PS384'): string
    {
        return implode('.', $this->tokenParts($algorithm));
    }

    private function tokenFromSignature(string $signature, string $algorithm = 'PS384'): string
    {
        return $this->signingInput($algorithm) . '.' . $this->encodeBase64Url($signature);
    }

    private function assertInvalidToken(JwToken $jwt, string $token): void
    {
        try {
            $jwt->validateToken($token);
            self::fail('Invalid token was accepted.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function assertInvalidCreation(JwToken $jwt): void
    {
        try {
            $jwt->createToken(['sub' => 'alice']);
            self::fail('Invalid key material was accepted.');
        } catch (InvalidArgumentException|JsonException $exception) {
            self::assertContains($exception->getMessage(), ['Invalid token.', 'Authentication configuration error.']);
        }
    }

    private function signWithOpenSslCli(string $data, string $digest, string $mgf, int $saltLength): string
    {
        $dataPath = tempnam(sys_get_temp_dir(), 'ps384_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'ps384_sig_');
        self::assertIsString($dataPath);
        self::assertIsString($signaturePath);
        file_put_contents($dataPath, $data);
        $command = sprintf('openssl dgst -%s -sign %s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d -sigopt rsa_mgf1_md:%s -out %s %s', escapeshellarg($digest), escapeshellarg($this->privateKeyPath), $saltLength, escapeshellarg($mgf), escapeshellarg($signaturePath), escapeshellarg($dataPath));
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

    private function verifyWithOpenSslCli(string $data, string $signature, string $digest, string $mgf, int $saltLength): bool
    {
        $dataPath = tempnam(sys_get_temp_dir(), 'ps384_verify_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'ps384_verify_sig_');
        self::assertIsString($dataPath);
        self::assertIsString($signaturePath);
        file_put_contents($dataPath, $data);
        file_put_contents($signaturePath, $signature);
        $command = sprintf('openssl dgst -%s -verify %s -signature %s -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:%d -sigopt rsa_mgf1_md:%s %s', escapeshellarg($digest), escapeshellarg($this->publicKeyPath), escapeshellarg($signaturePath), $saltLength, escapeshellarg($mgf), escapeshellarg($dataPath));
        $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($process);
        unlink($dataPath);
        unlink($signaturePath);

        return $exitCode === 0;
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

        return [$this->writeTemporaryKey($private, 'ps384_private_'), $this->writeTemporaryKey($details['key'], 'ps384_public_')];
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

        return [$this->writeTemporaryKey($private, 'ps384_ec_private_'), $this->writeTemporaryKey($details['key'], 'ps384_ec_public_')];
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
