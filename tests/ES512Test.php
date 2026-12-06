<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\EcStrategy;
use PHPUnit\Framework\TestCase;

final class ES512Test extends TestCase
{
    private const string P521_ORDER_HEX = '01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409';
    /** Public key converted from the RFC 7515 Appendix A.4 P-521 JWK. */
    private const string RFC7515_PUBLIC_KEY = <<<'PEM'
-----BEGIN PUBLIC KEY-----
MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQB6SkFDxJPxrxVx9U5M2Xfne9KsMIs
sleY+TTrBOPGuuNwGlenkQ6dgb82MVno68sVXWNJ9L22zPipTFxZx6rBAaQANKZE
DjdnUNI3H9G9wsjztx0vTuXqNDLIFcyjFWD+XZOH7HdLVYOGMOXLv1qMvgqR3QBk
xpmaH25uZ/rd7eTIyPY=
-----END PUBLIC KEY-----
PEM;
    private const string RFC7515_SIGNATURE = 'AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZqwqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8KpEHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn';

    private string $privateKeyPath;
    private string $publicKeyPath;

    protected function setUp(): void
    {
        [$this->privateKeyPath, $this->publicKeyPath] = $this->generateEcKeyPair('secp521r1');
    }

    protected function tearDown(): void
    {
        foreach ([$this->privateKeyPath ?? null, $this->publicKeyPath ?? null] as $path) {
            if (is_string($path) && file_exists($path)) {
                unlink($path);
            }
        }
    }

    public function testEs512SignsVerifiesAndUses132ByteJoseSignature(): void
    {
        $jwt = $this->newToken();
        $token = $jwt->createToken(['sub' => 'alice']);
        $parts = explode('.', $token);
        $signature = $this->decodeBase64Url($parts[2]);

        self::assertSame(132, strlen($signature));
        self::assertSame(176, strlen($parts[2]));
        self::assertTrue($jwt->validateToken($token));
    }

    public function testEs512SupportsKidRotation(): void
    {
        [$private2, $public2] = $this->generateEcKeyPair('secp521r1');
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

    public function testEs512VerifiesTheRfc7515AppendixA4Vector(): void
    {
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $signature = $this->decodeBase64Url(self::RFC7515_SIGNATURE);
        $publicKey = openssl_pkey_get_public(self::RFC7515_PUBLIC_KEY);
        self::assertNotFalse($publicKey);

        self::assertSame(132, strlen($signature));
        self::assertSame(
            1,
            openssl_verify(
                'eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA',
                $toDer($signature),
                $publicKey,
                OPENSSL_ALGO_SHA512,
            ),
        );
    }

    /**
     * The fixture is generated independently with `openssl dgst -sha512 -sign`.
     * OpenSSL CLI is not used by the production implementation.
     */
    public function testEs512InteroperatesWithIndependentOpenSslFixture(): void
    {
        $signature = $this->derToJose($this->signWithOpenSslCli($this->signingInput(), 'sha512'));

        self::assertTrue($this->newToken()->validateToken($this->tokenFromSignature($signature)));
    }

    public function testEs512RejectsP521SignaturesUsingOtherHashes(): void
    {
        foreach (['sha256', 'sha384'] as $digest) {
            $signature = $this->derToJose($this->signWithOpenSslCli($this->signingInput(), $digest));
            self::assertFalse($this->newToken()->validateToken($this->tokenFromSignature($signature)));
        }
    }

    public function testEs512RejectsIncompatibleCurvesAndKeyTypes(): void
    {
        foreach (['prime256v1', 'secp384r1', 'secp256k1'] as $curve) {
            [$private, $public] = $this->generateEcKeyPair($curve);
            try {
                $jwt = new JwToken('unused', 'ES512', $private, $public);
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
    }

    public function testEs512RejectsRsaKeysAndAlgorithmSubstitution(): void
    {
        [$rsaPrivate, $rsaPublic] = $this->generateRsaKeyPair();
        try {
            $jwt = new JwToken('unused', 'ES512', $rsaPrivate, $rsaPublic);
            $this->assertInvalidCreation($jwt);
        } finally {
            unlink($rsaPrivate);
            unlink($rsaPublic);
        }
    }

    public function testEs512RejectsEd25519AndInvalidPrivateKeyMaterial(): void
    {
        $keyPair = sodium_crypto_sign_keypair();
        $private = $this->writeTemporaryKey(sodium_crypto_sign_secretkey($keyPair), 'es512_ed_private_');
        $public = $this->writeTemporaryKey(sodium_crypto_sign_publickey($keyPair), 'es512_ed_public_');
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'ES512', $private, $public));
        } finally {
            unlink($private);
            unlink($public);
        }

        $invalid = $this->writeTemporaryKey('not-a-private-key', 'es512_invalid_');
        try {
            $this->assertInvalidCreation(new JwToken('unused', 'ES512', $invalid, $this->publicKeyPath));
        } finally {
            unlink($invalid);
        }
    }

    public function testEs512RejectsAMismatchedPublicKey(): void
    {
        [$private2, $public2] = $this->generateEcKeyPair('secp521r1');
        try {
            $jwt = new JwToken('unused', 'ES512', $this->privateKeyPath, $public2);
            $token = $jwt->createToken(['sub' => 'alice']);
            self::assertFalse($jwt->validateToken($token));
        } finally {
            unlink($private2);
            unlink($public2);
        }
    }

    public function testEs512RejectsEs256AndEs384Tokens(): void
    {
        foreach ([['prime256v1', 'ES256'], ['secp384r1', 'ES384']] as [$curve, $algorithm]) {
            [$private, $public] = $this->generateEcKeyPair($curve);
            try {
                $token = (new JwToken('unused', $algorithm, $private, $public))->createToken(['sub' => 'alice']);
                $this->assertInvalidToken($this->newToken(), $token);
            } finally {
                unlink($private);
                unlink($public);
            }
        }
    }

    public function testEs512RejectsInvalidLengthsDerAndTampering(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));

        foreach ([131, 133] as $length) {
            $parts[2] = $this->encodeBase64Url(str_repeat('A', $length));
            try {
                $jwt->validateToken(implode('.', $parts));
                self::fail('Invalid ES512 signature size was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }

        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $parts[2] = $this->encodeBase64Url("\x30\x06\x02\x01\x01\x02\x01\x01");
        $this->assertInvalidToken($jwt, implode('.', $parts));

        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $payload = json_decode($this->decodeBase64Url($parts[1]), true, 512, JSON_THROW_ON_ERROR);
        $payload['sub'] = 'attacker';
        $parts[1] = $this->encodeBase64Url(json_encode($payload, JSON_THROW_ON_ERROR));
        self::assertFalse($jwt->validateToken(implode('.', $parts)));
    }

    public function testEs512RejectsUnknownKidAndEmbeddedJwk(): void
    {
        $jwt = $this->newToken();
        $parts = explode('.', $jwt->createToken(['sub' => 'alice']));
        $header = json_decode($this->decodeBase64Url($parts[0]), true, 512, JSON_THROW_ON_ERROR);
        $header['kid'] = '../private.pem';
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $this->assertInvalidToken($jwt, implode('.', $parts));

        $header['kid'] = 'missing';
        $header['jwk'] = ['kty' => 'EC', 'crv' => 'P-521', 'x' => 'attacker', 'y' => 'attacker'];
        $parts[0] = $this->encodeBase64Url(json_encode($header, JSON_THROW_ON_ERROR));
        $this->assertInvalidToken($jwt, implode('.', $parts));
    }

    public function testEs512ComponentBoundariesUseP521OrderAndSevenBitConstraint(): void
    {
        $jwt = $this->newToken();
        $toDer = $this->privateMethod($jwt, 'joseToDerSignature');
        $fromDer = $this->privateMethod($jwt, 'derToJoseSignature');
        $one = str_repeat("\0", 65) . "\x01";
        $order = hex2bin(self::P521_ORDER_HEX);
        self::assertIsString($order);
        $orderMinusOne = $this->decrementBinary($order);
        $orderPlusOne = $this->incrementBinary($order);
        $validMaximum = "\x01" . str_repeat("\xFF", 65);

        foreach ([$one, str_repeat("\0", 65) . "\xFF", $orderMinusOne] as $component) {
            $jose = $component . $one;
            self::assertSame($jose, $fromDer($toDer($jose)));
        }

        foreach ([str_repeat("\0", 66), $order, $orderPlusOne, $validMaximum, "\x02" . str_repeat("\0", 65), "\x80" . str_repeat("\0", 65), str_repeat("\xFF", 66)] as $component) {
            try {
                $toDer($component . $one);
                self::fail('Out-of-range ES512 component was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }
    }

    public function testEs512DerParserHandlesShortAndLongFormLengths(): void
    {
        $fromDer = $this->privateMethod($this->newToken(), 'derToJoseSignature');
        $r = "\x01" . str_repeat("\0", 65);
        $s = $r;
        $shortR = str_repeat("\x01", 63);
        $shortS = str_repeat("\x01", 58);
        $longR = str_repeat("\x01", 64);
        $longS = str_repeat("\x01", 60);

        self::assertSame($r . $s, $fromDer($this->derSequence($r, $s)));
        self::assertSame(str_repeat("\0", 3) . $shortR . str_repeat("\0", 8) . $shortS, $fromDer($this->derSequence($shortR, $shortS)));
        self::assertSame(str_repeat("\0", 2) . $longR . str_repeat("\0", 6) . $longS, $fromDer($this->derSequence($longR, $longS)));

        foreach ([
            "\x30\x80\x00\x00",
            "\x30\x82\x00\x88" . str_repeat("\x01", 136),
            "\x30\x81\x88\x02\x81\x00" . str_repeat("\x01", 128),
            "\x30\x81\x88\x02\x81\x42" . str_repeat("\x01", 66),
            "\x30\x81\x88\x02\x42" . str_repeat("\x01", 66),
        ] as $invalid) {
            try {
                $fromDer($invalid);
                self::fail('Non-canonical or malformed DER was accepted.');
            } catch (InvalidArgumentException $exception) {
                self::assertSame('Invalid token.', $exception->getMessage());
            }
        }
    }

    private function newToken(): JwToken
    {
        return new JwToken('unused', 'ES512', $this->privateKeyPath, $this->publicKeyPath);
    }

    private function signingInput(): string
    {
        return $this->tokenParts()[0] . '.' . $this->tokenParts()[1];
    }

    /** @return array{0:string,1:string} */
    private function tokenParts(): array
    {
        return [
            $this->encodeBase64Url(json_encode(['alg' => 'ES512', 'typ' => 'JWT'], JSON_THROW_ON_ERROR)),
            $this->encodeBase64Url(json_encode(['sub' => 'alice'], JSON_THROW_ON_ERROR)),
        ];
    }

    private function tokenFromSignature(string $signature): string
    {
        return $this->signingInput() . '.' . $this->encodeBase64Url($signature);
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
        } catch (InvalidArgumentException $exception) {
            self::assertSame('Invalid token.', $exception->getMessage());
        }
    }

    private function derSequence(string $r, string $s): string
    {
        $integer = static fn (string $value): string => "\x02" . self::derLength(strlen($value)) . $value;
        $body = $integer($r) . $integer($s);

        return "\x30" . self::derLength(strlen($body)) . $body;
    }

    private static function derLength(int $length): string
    {
        if ($length < 0x80) {
            return chr($length);
        }

        return "\x81" . chr($length);
    }

    private function derToJose(string $der): string
    {
        return ($this->privateMethod($this->newToken(), 'derToJoseSignature'))($der);
    }

    /** @return Closure(string): string */
    private function privateMethod(JwToken $jwt, string $method): Closure
    {
        $strategy = new EcStrategy();
        $parameters = $strategy->parameters(AlgorithmRegistry::resolve('ES512'));

        return match ($method) {
            'derToJoseSignature' => static fn (string $value): string => $strategy->derToJoseSignature($value, $parameters),
            'joseToDerSignature' => static fn (string $value): string => $strategy->joseToDerSignature($value, $parameters),
            default => throw new InvalidArgumentException('Unknown EC conversion.'),
        };
    }

    private function signWithOpenSslCli(string $data, string $digest): string
    {
        $dataPath = tempnam(sys_get_temp_dir(), 'es512_data_');
        $signaturePath = tempnam(sys_get_temp_dir(), 'es512_sig_');
        self::assertIsString($dataPath);
        self::assertIsString($signaturePath);
        file_put_contents($dataPath, $data);
        $command = sprintf('openssl dgst -%s -sign %s -out %s %s', escapeshellarg($digest), escapeshellarg($this->privateKeyPath), escapeshellarg($signaturePath), escapeshellarg($dataPath));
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
    private function generateEcKeyPair(string $curve): array
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
        self::assertNotFalse($key);
        $private = '';
        self::assertTrue(openssl_pkey_export($key, $private));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        return [$this->writeTemporaryKey($private, 'es512_private_'), $this->writeTemporaryKey($details['key'], 'es512_public_')];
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

        return [$this->writeTemporaryKey($private, 'es512_rsa_private_'), $this->writeTemporaryKey($details['key'], 'es512_rsa_public_')];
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
