<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Algorithm;

/** @internal Immutable trusted description of one configured JOSE algorithm. */
final readonly class AlgorithmDescriptor
{
    public function __construct(
        public string $identifier,
        public AlgorithmFamily $family,
        public string $backend,
        public ?string $hmacAlgorithm = null,
        public ?int $hmacMinimumKeyBytes = null,
        public ?int $opensslHash = null,
        public ?int $rsaPssSaltLength = null,
        public ?string $curve = null,
        public ?int $componentBytes = null,
        public ?int $signatureBytes = null,
        public ?string $orderHex = null,
    ) {
    }
}
