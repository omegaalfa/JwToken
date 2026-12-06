<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Validation;

/** @internal Validator for configured JWT Claims Set policies. */
final class ClaimsValidator
{
    private const int MAX_TIMESTAMP_OFFSET = 315360000;

    /**
     * @param array<string, mixed> $payload
     */
    public function validate(
        array $payload,
        int $clockSkew,
        int $maxTokenAge,
        bool $requireIssuedAt,
        bool $requireExpiration,
        bool $audienceIsObject,
        ?string $expectedIssuer,
        ?string $expectedSubject,
        ?string $expectedAudience,
    ): bool {
        $now = time();

        if ($requireExpiration && !array_key_exists('exp', $payload)) {
            return false;
        }

        if ($requireIssuedAt && !array_key_exists('iat', $payload)) {
            return false;
        }

        if (array_key_exists('exp', $payload) && !is_int($payload['exp'])) {
            return false;
        }

        if (isset($payload['exp']) && is_int($payload['exp'])) {
            if ($payload['exp'] > $now + self::MAX_TIMESTAMP_OFFSET) {
                return false;
            }

            if ($payload['exp'] < $now - $clockSkew) {
                return false;
            }
        }

        if (array_key_exists('nbf', $payload) && !is_int($payload['nbf'])) {
            return false;
        }

        if (isset($payload['nbf']) && is_int($payload['nbf'])) {
            if ($payload['nbf'] > $now + self::MAX_TIMESTAMP_OFFSET) {
                return false;
            }

            if ($payload['nbf'] > $now + $clockSkew) {
                return false;
            }
        }

        if (array_key_exists('iat', $payload) && !is_int($payload['iat'])) {
            return false;
        }

        if (isset($payload['iat']) && is_int($payload['iat'])) {
            if ($payload['iat'] < $now - $maxTokenAge) {
                return false;
            }

            if ($payload['iat'] > $now + $clockSkew) {
                return false;
            }

            if ($payload['iat'] > $now + self::MAX_TIMESTAMP_OFFSET) {
                return false;
            }
        }

        if ($expectedIssuer !== null && (!isset($payload['iss']) || $payload['iss'] !== $expectedIssuer)) {
            return false;
        }

        if ($expectedSubject !== null && (!array_key_exists('sub', $payload) || !is_string($payload['sub']) || $payload['sub'] !== $expectedSubject)) {
            return false;
        }

        if ($expectedAudience !== null) {
            if (!isset($payload['aud'])) {
                return false;
            }

            if ($audienceIsObject) {
                return false;
            }

            $audience = $payload['aud'];
            if (is_array($audience)) {
                if (!array_is_list($audience) || array_filter($audience, static fn (mixed $value): bool => !is_string($value)) !== []) {
                    return false;
                }
                $audiences = $audience;
            } elseif (is_string($audience)) {
                $audiences = [$audience];
            } else {
                return false;
            }

            if (!in_array($expectedAudience, $audiences, true)) {
                return false;
            }
        }

        return true;
    }
}
