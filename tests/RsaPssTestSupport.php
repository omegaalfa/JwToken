<?php

declare(strict_types=1);

namespace tests;

trait RsaPssTestSupport
{
    protected function requireExplicitRsaPssSaltLengthSupport(): void
    {
        if (
            !extension_loaded('openssl')
            || !function_exists('openssl_sign')
            || !function_exists('openssl_verify')
            || !defined('OPENSSL_PKCS1_PSS_PADDING')
            || (new \ReflectionFunction('openssl_sign'))->getNumberOfParameters() < 6
            || (new \ReflectionFunction('openssl_verify'))->getNumberOfParameters() < 6
        ) {
            self::markTestSkipped('This test requires native OpenSSL RSA-PSS APIs with explicit salt-length support.');
        }
    }

    protected static function supportsExplicitRsaPssSaltLength(): bool
    {
        return extension_loaded('openssl')
            && function_exists('openssl_sign')
            && function_exists('openssl_verify')
            && defined('OPENSSL_PKCS1_PSS_PADDING')
            && (new \ReflectionFunction('openssl_sign'))->getNumberOfParameters() >= 6
            && (new \ReflectionFunction('openssl_verify'))->getNumberOfParameters() >= 6;
    }
}
