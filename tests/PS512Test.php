<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;
use tests\RsaPssTestSupport;

final class PS512Test extends TestCase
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

    public function testPs512SignsVerifiesAndUsesModulusSizedSignature(): void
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

    public function testPs512Supports2048bit3072bitAnd4096bitRsaKeys(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach ([2048, 3072, 4096] as $bits) {
            [$private, $public] = $this->generateRsaKeyPair($bits);
            try {
                $jwt = new JwToken('unused', 'PS512', $private, $public);
                self::assertTrue($jwt->validateToken($jwt->createToken(['sub' => 'alice'])));
            } finally {
                unlink($private);
                unlink($public);
            }
        }
    }

    public function testPs512SupportsKidRotation(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$private2, $public2] = $this->generateRsaKeyPair(2048);
        try {
            $jwt = $this->newToken();
            $jwt->setRsaKeyPaths(['v1' => $this->privateKeyPath, 'v2' => $private2], ['v1' => $this->publicKeyPath, 'v2' => $public2]);
            self::assertTrue($jwt->validateToken($jwt->createToken(['sub' => 'alice'], 60, ['kid' => 'v2'])));
        } finally {
            unlink($private2);
            unlink($public2);
        }
    }

    /** OpenSSL CLI is used only for an independent interoperability fixture. */
    public function testPs512InteroperatesWithIndependentOpenSslAndUsesSha512Mgf1Sha512(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha512', 'sha512', 64);

        self::assertTrue($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        self::assertTrue($this->verifyWithOpenSslCli($this->signingInput(), $this->newToken()->generateSignature(...$this->tokenParts()), 'sha512', 'sha512', 64));
    }

    public function testPs512SignaturesAreProbabilistic(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $jwt = $this->newToken();
        $first = $jwt->generateSignature(...$this->tokenParts());
        $second = $jwt->generateSignature(...$this->tokenParts());

        self::assertNotSame($first, $second);
        self::assertSame(256, strlen($first));
        self::assertSame(256, strlen($second));
    }

    public function testPs512RejectsEverySaltLengthOtherThan64Bytes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        // For a 2048-bit modulus and SHA-512, RFC 8017 permits at most 190 salt bytes.
        foreach ([0, 20, 32, 48, 63, 65, 190] as $saltLength) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha512', 'sha512', $saltLength);

            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }

        $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha512', 'sha512', 64);
        self::assertTrue($this->newToken()->validateToken($this->tokenFromSignature($signature)));
    }

    public function testPs512RejectsMismatchedMgfsAndHashes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        foreach (['sha1', 'sha256', 'sha384'] as $mgf) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), 'sha512', $mgf, 64);
            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }

        foreach (['sha256', 'sha384'] as $digest) {
            $signature = $this->signWithOpenSslCli($this->signingInput(), $digest, $digest, 64);
            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testPs512RejectsFamilyConfusionWithPssAndPkcs1Algorithms(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $ps256 = new JwToken('unused', 'PS256', $this->privateKeyPath, $this->publicKeyPath);
        $ps384 = new JwToken('unused', 'PS384', $this->privateKeyPath, $this->publicKeyPath);
        $ps512Signature = $this->newToken()->generateSignature(...$this->tokenParts());

        self::assertFalse($ps256->validateToken($this->tokenFromSignature($ps512Signature, 'PS256')));
        self::assertFalse($ps384->validateToken($this->tokenFromSignature($ps512Signature, 'PS384')));

        foreach (['sha256' => 'RS256', 'sha384' => 'RS384', 'sha512' => 'RS512'] as $digest => $algorithm) {
            $signature = '';
            self::assertTrue(openssl_sign($this->signingInput($algorithm), $signature, file_get_contents($this->privateKeyPath), constant('OPENSSL_ALGO_' . strtoupper($digest))));
            $this->assertInvalidToken($this->newToken(), $this->tokenFromSignature($signature, $algorithm));
        }

        $ps256Signature = $ps256->generateSignature(...$this->tokenParts());
        self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($ps256Signature)));

        $ps384Signature = $ps384->generateSignature(...$this->tokenParts());
        self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($ps384Signature)));

        $rs512 = new JwToken('unused', 'RS512', $this->privateKeyPath, $this->publicKeyPath);
        self::assertFalse($rs512->validateToken($this->tokenFromSignature($ps512Signature, 'RS512')));
    }

    public function testPs512RejectsNoneVariantsAndPemMaterialAsHmacSecret(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $parts = explode('.', $this->newToken()->createToken(['sub' => 'alice']));
        foreach (['none', 'NONE', 'None', ''] as $algorithm) {
            $header = ['alg' => $algorithm, 'typ' => 'JWT'];
            $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
            $this->assertInvalidToken($this->newToken(), implode('.', $parts));
        }

        try {
            new JwToken(file_get_contents($this->publicKeyPath), 'HS512');
            self::fail('PEM material was accepted as an HMAC secret.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Cannot use RSA/PEM key as HMAC secret.', $exception->getMessage());
        }
    }

    public function testPs512RejectsTamperingWrongKeysMalformedHeadersAndEmbeddedJwk(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        [$wrongPrivate, $wrongPublic] = $this->generateRsaKeyPair(2048);
        try {
            $token = $this->newToken()->createToken(['sub' => 'alice']);
            self::assertFalse((new JwToken('unused', 'PS512', $wrongPrivate, $wrongPublic))->validateToken($token));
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

        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = '../../etc/passwd';
        $header['jwk'] = ['kty' => 'RSA', 'n' => 'attacker', 'e' => 'AQAB'];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $this->assertInvalidToken($jwt, implode('.', $parts));
    }

    public function testPs512RejectsInvalidSignatureSizesAndUnsupportedKeyTypes(): void
    {
        $this->requireExplicitRsaPssSaltLengthSupport();
        $parts = explode('.', $this->newToken()->createToken(['sub' => 'alice']));
        foreach ([255, 257] as $length) {
            $parts[2] = $this->encodeBase64Url(str_repeat('A', $length));
            $this->assertInvalidToken($this->newToken(), implode('.', $parts));
        }

        $parts[2] = '';
        $this->assertInvalidToken($this->newToken(), implode('.', $parts));

        $parts[2] = 'invalid*base64';
        $this->assertInvalidToken($this->newToken(), implode('.', $parts));

        [$ecPrivate, $ecPublic] = $this->generateEcKeyPair();
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'PS512', $ecPrivate, $ecPublic));
        } finally {
            unlink($ecPrivate);
            unlink($ecPublic);
        }

        [$smallPrivate, $smallPublic] = $this->generateRsaKeyPair(1024);
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'PS512', $smallPrivate, $smallPublic));
        } finally {
            unlink($smallPrivate);
            unlink($smallPublic);
        }
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'PS512', $this->privateKeyPath, $this->publicKeyPath);
    }

    /** @return array{0:string,1:string} */
    private function tokenParts(string $algorithm = 'PS512'): array
    {
        return [
            $this->encodeBase64Url(json_encode(['alg' => $algorithm, 'typ' => 'JWT'], JSON_THROW_ON_ERROR)),
            $this->encodeBase64Url(json_encode(['sub' => 'alice'], JSON_THROW_ON_ERROR)),
        ];
    }

    private function signingInput(string $algorithm = 'PS512'): string
    {
        return implode('.', $this->tokenParts($algorithm));
    }

    private function tokenFromSignature(string $signature, string $algorithm = 'PS512'): string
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
        $dataPath = tempnam(sys_get_temp_dir(), 'ps512_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'ps512_sig_');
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
        $dataPath = tempnam(sys_get_temp_dir(), 'ps512_verify_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'ps512_verify_sig_');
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

        return [$this->writeTemporaryKey($private, 'ps512_private_'), $this->writeTemporaryKey($details['key'], 'ps512_public_')];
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

        return [$this->writeTemporaryKey($private, 'ps512_ec_private_'), $this->writeTemporaryKey($details['key'], 'ps512_ec_public_')];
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
