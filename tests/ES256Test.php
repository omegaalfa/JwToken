<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\EcStrategy;
use PHPUnit\Framework\TestCase;

final class ES256Test extends TestCase
{
    private string $privateKeyPath;
    private string $publicKeyPath;

    protected function setUp(): void
    {
        [$this->privateKeyPath, $this->publicKeyPath] = $this->generateEcKeyPair('prime256v1');
    }

    protected function tearDown(): void
    {
        foreach ([$this->privateKeyPath ?? null, $this->publicKeyPath ?? null] as $path) {
            if (is_string($path) && file_exists($path)) {
                unlink($path);
            }
        }
    }

    public function testEs256SignsVerifiesAndUses64ByteJoseSignature(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $signature = $this->decodeBase64Url($parts[2]);

        self::assertSame(64, strlen($signature));
        self::assertTrue($jwt->validateToken($token));
    }

    public function testEs256SupportsKidRotation(): void
    {
        [$private2, $public2] = $this->generateEcKeyPair('prime256v1');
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

    public function testEs256RejectsWrongCurvesAndKeyTypes(): void
    {
        foreach (['secp256k1', 'secp384r1', 'secp521r1'] as $curve) {
            [$private, $public] = $this->generateEcKeyPair($curve);
            try {
                $jwt = new JwToken('unused', 'ES256', $private, $public);
                try {
                    $jwt->createToken(['sub' => 'alice']);
                    self::fail('An incompatible EC curve was accepted.');
                } catch (InvalidArgumentException $exception) {
                    self::assertSame('Invalid token.', $exception->getMessage());
                }
            } finally {
                unlink($private);
                unlink($public);
            }
        }
    }

    public function testEs256RejectsRsaAndEd25519Keys(): void
    {
        [$rsaPrivate, $rsaPublic] = $this->generateRsaKeyPair();
        try {
            $jwt = new JwToken('unused', 'ES256', $rsaPrivate, $rsaPublic);
            $this->expectException(InvalidArgumentException::class);
            $this->expectExceptionMessage('Invalid token.');
            $jwt->createToken(['sub' => 'alice']);
        } finally {
            unlink($rsaPrivate);
            unlink($rsaPublic);
        }
    }

    public function testEs256RejectsEd25519KeyMaterial(): void
    {
        $keyPair = sodium_crypto_sign_keypair();
        $private = $this->writeTemporaryKey(sodium_crypto_sign_secretkey($keyPair), 'ed_private_');
        $public = $this->writeTemporaryKey(sodium_crypto_sign_publickey($keyPair), 'ed_public_');
        try {
            $jwt = new JwToken('unused', 'ES256', $private, $public);
            $this->expectException(InvalidArgumentException::class);
            $this->expectExceptionMessage('Invalid token.');
            $jwt->createToken(['sub' => 'alice']);
        } finally {
            unlink($private);
            unlink($public);
        }
    }

    public function testEs256RejectsTamperingAlgorithmConfusionEmbeddedKeysAndMalformedSignatures(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);

        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['alg'] = 'HS256';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $jwt->validateToken(implode('.', $parts));
    }

    public function testEs256RejectsHeaderPayloadAndSignatureTampering(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);

        $payload = json_decode($this->decodeBase64Url($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payload['sub'] = 'attacker';
        $parts[1] = $this->encodeBase64Url(json_encode($payload, JSON_THROW_ON_ERROR));
        self::assertFalse($jwt->validateToken(implode('.', $parts)));

        $parts = explode('.', $token);
        $parts[0][0] = $parts[0][0] === 'e' ? 'f' : 'e';
        try {
            self::assertFalse($jwt->validateToken(implode('.', $parts)));
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }

        $parts = explode('.', $token);
        $signature = $this->decodeBase64Url($parts[2]);
        $signature[0] = chr(ord($signature[0]) ^ 1);
        $parts[2] = $this->encodeBase64Url($signature);
        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testEs256RejectsUnknownKidAndUntrustedJwk(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = 'unknown';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        self::expectException(InvalidArgumentException::class);
        self::expectExceptionMessage('Invalid token.');
        $jwt->validateToken(implode('.', $parts));
    }

    public function testEs256DoesNotTrustEmbeddedJwk(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['jwk'] = [
            'kty' => 'EC',
            'crv' => 'P-256',
            'x' => 'attacker-controlled',
            'y' => 'attacker-controlled',
        ];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));

        try {
            self::assertFalse($jwt->validateToken(implode('.', $parts)));
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testEs256RejectsSignatureLengthsAndDerDirectly(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);

        foreach ([63, 65] as $length) {
            $parts[2] = $this->encodeBase64Url(str_repeat('A', $length));
            try {
                $jwt->validateToken(implode('.', $parts));
                self::fail('Invalid JOSE signature length was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        $parts[2] = $this->encodeBase64Url("\x30\x06\x02\x01\x01\x02\x01\x01");
        try {
            $jwt->validateToken(implode('.', $parts));
            self::fail('DER signature was accepted as JOSE signature.');
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    public function testDerJoseConversionRejectsMalformedAndOutOfRangeValues(): void
    {
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');

        $validJose = str_repeat("\x01", 64);
        $der = $toDer($validJose);
        self::assertSame($validJose, $fromDer($der));

        $highBitJose = "\x80" . str_repeat("\x01", 31) . "\x80" . str_repeat("\x01", 31);
        self::assertSame($highBitJose, $fromDer($toDer($highBitJose)));

        $invalidInputs = [
            str_repeat("\0", 64),
            str_repeat("\xFF", 64),
            "\x30\x06\x02\x01\0\x02\x01\x01",
            "\x30\x07\x02\x02\x00\x01\x02\x01\x01",
            "\x30\x07\x02\x02\x80\x01\x02\x01\x01",
            "\x30\x06\x02\x01\x01\x02\x01\x01\0",
            "\x30\x80\x02\x01\x01\x02\x01\x01\0\0",
        ];

        foreach ($invalidInputs as $invalid) {
            try {
                if (strlen($invalid) === 64) {
                    $toDer($invalid);
                } else {
                    $fromDer($invalid);
                }
                self::fail('Malformed ECDSA input was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }
    }

    public function testRfc7515A3JoseSignatureConversion(): void
    {
        $jwt = $this->newToken();
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $r = hex2bin('0ed1215379636c483c2f7f155807d402a3b228032af97c7e17819ac3169ea665');
        $s = hex2bin('c50a07d38c3c70e5d8f12daf084a5480a66590c5f293509a8f3f7f8a83a354d5');
        self::assertIsString($r);
        self::assertIsString($s);
        $jose = $r . $s;

        self::assertSame($jose, $fromDer("\x30\x45\x02\x20" . $r . "\x02\x21\x00" . $s));
        self::assertSame($jose, $fromDer($toDer($jose)));
        self::assertSame(64, strlen($jose));
    }

    public function testRfc7515A3SignatureVerifiesWithOpenSsl(): void
    {
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $header = 'eyJhbGciOiJFUzI1NiJ9';
        $payload = 'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ';
        $signature = 'DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q';
        $publicKey = openssl_pkey_get_public($this->rfc7515P256PublicKeyPem());
        self::assertNotFalse($publicKey);

        self::assertSame(
            1,
            openssl_verify($header . '.' . $payload, $toDer($this->decodeBase64Url($signature)), $publicKey, OPENSSL_ALGO_SHA256),
        );
    }

    /** @return Closure(string): string */
    private function privateMethod(JwToken $jwt, string $method): Closure
    {
        $strategy = new EcStrategy();
        $parameters = $strategy->parameters(AlgorithmRegistry::resolve('ES256'));

        return match ($method) {
            'derToJoseSignature' => static fn (string $value): string => $strategy->derToJoseSignature($value, $parameters),
            'joseToDerSignature' => static fn (string $value): string => $strategy->joseToDerSignature($value, $parameters),
            default => throw new InvalidArgumentException('Unknown EC conversion.'),
        };
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'ES256', $this->privateKeyPath, $this->publicKeyPath);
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

        return [$this->writeTemporaryKey($private, 'ec_private_'), $this->writeTemporaryKey($details['key'], 'ec_public_')];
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

        return [$this->writeTemporaryKey($private, 'rsa_private_'), $this->writeTemporaryKey($details['key'], 'rsa_public_')];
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

    private function rfc7515P256PublicKeyPem(): string
    {
        $algorithm = "\x30\x13\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07";
        $point = "\x04" . $this->decodeBase64Url('f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU')
            . $this->decodeBase64Url('x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0');
        $bitString = "\x03" . chr(strlen($point) + 1) . "\0" . $point;
        $subjectPublicKeyInfo = $algorithm . $bitString;

        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode("\x30" . chr(strlen($subjectPublicKeyInfo)) . $subjectPublicKeyInfo), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }
}
