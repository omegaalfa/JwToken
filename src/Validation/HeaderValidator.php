<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Validation;

use InvalidArgumentException;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;

/** @internal Semantic validator for a decoded JWT header. */
final class HeaderValidator
{
    private const string KID_PATTERN = '/^[a-zA-Z0-9_-]{1,64}$/';
    private const string GENERIC_VALIDATION_ERROR = 'Invalid token.';

    /**
     * @param array<string, mixed> $header
     */
    public function validate(array $header, AlgorithmDescriptor $descriptor, string $configuredAlgorithm): void
    {
        $this->validateCriticalHeaders($header);

        $headerAlgorithm = $header['alg'] ?? null;
        if (!is_string($headerAlgorithm)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($headerAlgorithm === '' || strtolower($headerAlgorithm) === 'none') {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if (AlgorithmRegistry::familyOf($headerAlgorithm) !== $descriptor->family) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        if ($headerAlgorithm !== $configuredAlgorithm || ($header['typ'] ?? null) !== 'JWT') {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }

    public function validateKidFormat(string $kid): void
    {
        if (!preg_match(self::KID_PATTERN, $kid)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }

    /**
     * @param array<string, mixed> $header
     */
    private function validateCriticalHeaders(array $header): void
    {
        if (!array_key_exists('crit', $header)) {
            return;
        }

        $crit = $header['crit'];
        if (!is_array($crit) || !array_is_list($crit) || $crit === []) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        /** @var array<string, bool> $seen */
        $seen = [];
        foreach ($crit as $name) {
            if (
                !is_string($name) ||
                $name === '' ||
                isset($seen[$name]) ||
                !array_key_exists($name, $header)
            ) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            $seen[$name] = true;

            // No critical extension parameters are supported by this library.
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }
}
