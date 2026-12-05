<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\JwToken;
use PHPUnit\Framework\TestCase;
use tests\RsaPssTestSupport;

final class RsaPssBackendAvailabilityTest extends TestCase
{
    use RsaPssTestSupport;

    public function testPssAlgorithmsWorkOrFailExplicitlyAccordingToNativeSaltLengthSupport(): void
    {
        if (!self::supportsExplicitRsaPssSaltLength()) {
            foreach (['PS256', 'PS384', 'PS512'] as $algorithm) {
                try {
                    new JwToken('unused', $algorithm);
                    self::fail($algorithm . ' must reject a backend without explicit salt-length support.');
                } catch (InvalidArgumentException $exception) {
                    self::assertSame('RSA-PSS requires PHP 8.6 with explicit salt-length support.', $exception->getMessage());
                }
            }

            return;
        }

        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $privatePem = '';
        self::assertTrue(openssl_pkey_export($key, $privatePem));
        $details = openssl_pkey_get_details($key);
        self::assertIsArray($details);
        self::assertIsString($details['key'] ?? null);

        $directory = sys_get_temp_dir() . '/jwtoken-pss-capability-' . bin2hex(random_bytes(6));
        self::assertTrue(mkdir($directory, 0700));
        $privatePath = $directory . '/private.pem';
        $publicPath = $directory . '/public.pem';

        try {
            self::assertSame(strlen($privatePem), file_put_contents($privatePath, $privatePem));
            self::assertSame(strlen($details['key']), file_put_contents($publicPath, $details['key']));

            foreach (['PS256', 'PS384', 'PS512'] as $algorithm) {
                $jwt = new JwToken('unused', $algorithm, $privatePath, $publicPath);
                self::assertTrue($jwt->validateToken($jwt->createToken(['sub' => 'capability-probe'])));
            }
        } finally {
            unlink($privatePath);
            unlink($publicPath);
            rmdir($directory);
        }
    }
}
