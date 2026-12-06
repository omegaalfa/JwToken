<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\EcStrategy;
use PHPUnit\Framework\TestCase;

final class ES384Test extends TestCase
{
    private const string P384_ORDER_HEX = 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973';

    private string $privateKeyPath;
    private string $publicKeyPath;

    protected function setUp(): void
    {
        [$this->privateKeyPath, $this->publicKeyPath] = $this->generateEcKeyPair('secp384r1');
    }

    protected function tearDown(): void
    {
        foreach ([$this->privateKeyPath ?? null, $this->publicKeyPath ?? null] as $path) {
            if (is_string($path) && file_exists($path)) {
                unlink($path);
            }
        }
    }

    public function testEs384SignsVerifiesAndUses96ByteJoseSignature(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $signature = $this->decodeBase64Url($parts[2]);

        self::assertSame(96, strlen($signature));
        self::assertSame(128, strlen($parts[2]));
        self::assertTrue($jwt->validateToken($token));
    }

    public function testEs384SupportsKidRotation(): void
    {
        [$private2, $public2] = $this->generateEcKeyPair('secp384r1');
        try {
            $jwt = $this->newToken();
            $jwt->setEcKeyPaths(['v1' => $this->privateKeyPath, 'v2' => $private2], ['v1' => $this->publicKeyPath, 'v2' => $public2]);
            $token = $jwt->createToken(['sub' => 'alice'], 60, ['kid' => 'v2']);

            self::assertTrue($jwt->validateToken($token));
        } finally {
            unlink($private2);
            unlink($public2);
        }
    }

    /**
     * The fixture is produced independently with OpenSSL CLI using
     * `openssl dgst -sha384 -sign`; production code does not invoke OpenSSL CLI.
     */
    public function testEs384InteroperatesWithIndependentOpenSslFixture(): void
    {
        $signature = $this->derToJose($this->signWithOpenSslCli($this->signingInput(), 'sha384'));

        self::assertTrue($this->newToken()->validateToken($this->tokenFromSignature($signature)));
    }

    public function testEs384RejectsSha256AndSha512Signatures(): void
    {
        foreach (['sha256', 'sha512'] as $digest) {
            $signature = $this->derToJose($this->signWithOpenSslCli($this->signingInput(), $digest));
            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testEs384RejectsIncompatibleCurvesAndKeyTypes(): void
    {
        $curves = ['prime256v1', 'secp521r1', 'secp256k1'];
        if (in_array('brainpoolP384r1', openssl_get_curve_names(), true)) {
            $curves[] = 'brainpoolP384r1';
        }

        foreach ($curves as $curve) {
            [$private, $public] = $this->generateEcKeyPair($curve);
            try {
                $jwt = new JwToken('unused', 'ES384', $private, $public);
                try {
                    $jwt->createToken(['sub' => 'alice']);
                    self::fail('Incompatible EC curve was accepted.');
                } catch (InvalidArgumentException $exception) {
                    self::assertSame('Invalid token.', $exception->getMessage());
                }
            } finally {
                unlink($private);
                unlink($public);
            }
        }

        [$rsaPrivate, $rsaPublic] = $this->generateRsaKeyPair();
        try {
            $jwt = new JwToken('unused', 'ES384', $rsaPrivate, $rsaPublic);
            self::expectException(InvalidArgumentException::class);
            self::expectExceptionMessage('Invalid token.');
            $jwt->createToken(['sub' => 'alice']);
        } finally {
            unlink($rsaPrivate);
            unlink($rsaPublic);
        }
    }

    public function testEs384RejectsEs256SignaturesAndAlgorithmSubstitution(): void
    {
        [$es256Private, $es256Public] = $this->generateEcKeyPair('prime256v1');
        try {
            $es256 = new JwToken('unused', 'ES256', $es256Private, $es256Public);
            $es256Token = $es256->createToken(['sub' => 'alice']);
            $es384 = $this->newToken();

            self::expectException(InvalidArgumentException::class);
            self::expectExceptionMessage('Invalid token.');
            $es384->validateToken($es256Token);
        } finally {
            unlink($es256Private);
            unlink($es256Public);
        }
    }

    public function testEs256VerifierRejectsEs384Token(): void
    {
        [$es256Private, $es256Public] = $this->generateEcKeyPair('prime256v1');
        try {
            $es256 = new JwToken('unused', 'ES256', $es256Private, $es256Public);
            $es384Token = $this->newToken()->createToken(['sub' => 'alice']);

            self::expectException(InvalidArgumentException::class);
            self::expectExceptionMessage('Invalid token.');
            $es256->validateToken($es384Token);
        } finally {
            unlink($es256Private);
            unlink($es256Public);
        }
    }

    public function testEs384RejectsInvalidSignatureLengthsDerAndTampering(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));

        foreach ([95, 97] as $length) {
            $parts[2] = $this->encodeBase64Url(str_repeat('A', $length));
            try {
                $jwt->validateToken(implode('.', $parts));
                self::fail('Invalid ES384 signature size was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $parts[2] = $this->encodeBase64Url("\x30\x06\x02\x01\x01\x02\x01\x01");
        try {
            $jwt->validateToken(implode('.', $parts));
            self::fail('DER signature was accepted as JOSE signature.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $payload = json_decode($this->decodeBase64Url($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payload['sub'] = 'attacker';
        $parts[1] = $this->encodeBase64Url(json_encode($payload, JSON_THROW_ON_ERROR));
        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testEs384RejectsUnknownKidAndEmbeddedJwk(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = 'missing';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $jwt->validateToken(implode('.', $parts));
    }

    public function testEs384DoesNotTrustEmbeddedJwk(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['jwk'] = ['kty' => 'EC', 'crv' => 'P-384', 'x' => 'attacker', 'y' => 'attacker'];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        try {
            self::assertFalse($jwt->validateToken(implode('.', $parts)));
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testEs384ComponentBoundariesUseP384Order(): void
    {
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');
        $one = str_repeat("\0", 47) . "\x01";
        $order = hex2bin(self::P384_ORDER_HEX);
        self::assertIsString($order);
        $orderMinusOne = $this->decrementBinary($order);
        $orderPlusOne = $this->incrementBinary($order);
        $maximum = str_repeat("\xFF", 48);

        foreach ([$one, $orderMinusOne] as $component) {
            $jose = $component . $one;
            self::assertSame($jose, $fromDer($toDer($jose)));
        }

        foreach ([str_repeat("\0", 48), $order, $orderPlusOne, $maximum] as $component) {
            try {
                $toDer($component . $one);
                self::fail('Out-of-range ES384 component was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }
    }

    public function testEs384DerParserRejectsMalformedIntegers(): void
    {
        $jwt = $this->newToken();
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');
        $r = "\x01" . str_repeat("\0", 47);
        $s = "\x01" . str_repeat("\0", 47);

        foreach ([
            "\x30\x06\x02\x01\0\x02\x01\x01",
            "\x30\x07\x02\x02\0\x01\x02\x01\x01",
            "\x30\x07\x02\x02\x80\x01\x02\x01\x01",
            "\x30\x06\x02\x01\x01\x02\x01\x01\0",
            "\x30\x81\x06\x02\x01\x01\x02\x01\x01",
        ] as $invalid) {
            try {
                $fromDer($invalid);
                self::fail('Malformed DER was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        self::assertSame($r . $s, $fromDer("\x30\x64\x02\x30" . $r . "\x02\x30" . $s));
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'ES384', $this->privateKeyPath, $this->publicKeyPath);
    }

    private function signingInput(): string
    {
        return $this->tokenParts()[0] . '.' . $this->tokenParts()[1];
    }

    /** @return array{0:string,1:string} */
    private function tokenParts(): array
    {
        return [
            $this->encodeBase64Url(json_encode(['alg' => 'ES384', 'typ' => 'JWT'], JSON_THROW_ON_ERROR)),
            $this->encodeBase64Url(json_encode(['sub' => 'alice'], JSON_THROW_ON_ERROR)),
        ];
    }

    private function tokenFromSignature(string $signature): string
    {
        return $this->signingInput() . '.' . $this->encodeBase64Url($signature);
    }

    private function signWithOpenSslCli(string $data, string $digest): string
    {
        $dataPath = tempnam(sys_get_temp_dir(), 'es384_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'es384_sig_');
        self::assertIsString($dataPath);
        self::assertIsString($signaturePath);
        file_put_contents($dataPath, $data);
        $command = sprintf(
            'openssl dgst -%s -sign %s -out %s %s',
            escapeshellarg($digest),
            escapeshellarg($this->privateKeyPath),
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

    private function derToJose(string $der): string
    {
        return ($this->privateMethod($this->newToken(), 'derToJoseSignature'))($der);
    }

    /** @return Closure(string): string */
    private function privateMethod(JwToken $jwt, string $method): Closure
    {
        $strategy = new EcStrategy();
        $parameters = $strategy->parameters(AlgorithmRegistry::resolve('ES384'));

        return match ($method) {
            'derToJoseSignature' => static fn (string $value): string => $strategy->derToJoseSignature($value, $parameters),
            'joseToDerSignature' => static fn (string $value): string => $strategy->joseToDerSignature($value, $parameters),
            default => throw new InvalidArgumentException('Unknown EC conversion.'),
        };
    }

    /** @return array{0:string,1:string} */
    private function generateEcKeyPair(string $curve): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
        self::assertNotFalse($key);
        $private = '';
        self::assertTrue(openssl_pkey_export($key, $private));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [$this->writeTemporaryKey($private, 'es384_private_'), $this->writeTemporaryKey($details['key'], 'es384_public_')];
    }

    /** @return array{0:string,1:string} */
    private function generateRsaKeyPair(): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertNotFalse($key);
        $private = '';
        self::assertTrue(openssl_pkey_export($key, $private));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [$this->writeTemporaryKey($private, 'es384_rsa_private_'), $this->writeTemporaryKey($details['key'], 'es384_rsa_public_')];
    }

    private function writeTemporaryKey(string $key, string $prefix): string
    {
        $path = tempnam(sys_get_temp_dir(), $prefix);
        self::assertIsString($path);
        file_put_contents($path, $key);

        return $path;
    }

    private function decrementBinary(string $value): string
    {
        for ($index = strlen($value) - 1; $index >= 0; $index--) {
            $byte = ord($value[$index]);
            if ($byte > 0) {
                $value[$index] = chr($byte - 1);
                break;
            }
            $value[$index] = "\xFF";
        }

        return $value;
    }

    private function incrementBinary(string $value): string
    {
        for ($index = strlen($value) - 1; $index >= 0; $index--) {
            $byte = ord($value[$index]);
            if ($byte < 255) {
                $value[$index] = chr($byte + 1);
                break;
            }
            $value[$index] = "\0";
        }

        return $value;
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
