<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Validation;

use InvalidArgumentException;
use Omegaalfa\Jwtoken\RevocationStoreInterface;

/** @internal Validator for optional JTI revocation policies. */
final class RevocationValidator
{
    private const string GENERIC_VALIDATION_ERROR = 'Invalid token.';

    /**
     * @param array<string, mixed> $payload
     */
    public function validate(
        array $payload,
        ?RevocationStoreInterface $store,
        bool $requireJti,
    ): bool {
        if ($store === null) {
            return true;
        }

        $jti = $payload['jti'] ?? null;
        if ($requireJti && !$this->isValidJti($jti)) {
            return false;
        }

        if (array_key_exists('jti', $payload) && !$this->isValidJti($payload['jti'])) {
            return false;
        }

        if (isset($payload['jti']) && is_string($payload['jti'])) {
            try {
                if ($store->isRevoked($payload['jti'])) {
                    return false;
                }
            } catch (\Throwable $exception) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
            }
        }

        return true;
    }

    private function isValidJti(mixed $jti): bool
    {
        return is_string($jti) && strlen($jti) >= 16 && strlen($jti) <= 128;
    }
}
