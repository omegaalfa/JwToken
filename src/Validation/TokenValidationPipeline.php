<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Validation;

use InvalidArgumentException;
use JsonException;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Crypto\SignatureStrategy;
use Omegaalfa\Jwtoken\RevocationStoreInterface;

/** @internal Fixed-order JWT validation pipeline. */
final class TokenValidationPipeline
{
    private const string GENERIC_VALIDATION_ERROR = 'Invalid token.';

    public function __construct(
        private readonly TokenStructureValidator $structureValidator,
        private readonly HeaderValidator $headerValidator,
        private readonly RevocationValidator $revocationValidator,
        private readonly ClaimsValidator $claimsValidator,
        private readonly SignatureStrategy $signatureStrategy,
        private readonly AlgorithmDescriptor $algorithmDescriptor,
        private readonly string $configuredAlgorithm,
    ) {
    }

    /** @param \Closure $resolveVerificationKey */
    public function validate(
        string $token,
        ?RevocationStoreInterface $revocationStore,
        bool $requireJtiForRevocation,
        int $clockSkew,
        int $maxTokenAge,
        bool $requireIssuedAt,
        bool $requireExpiration,
        ?string $expectedIssuer,
        ?string $expectedSubject,
        ?string $expectedAudience,
        \Closure $resolveVerificationKey,
    ): bool {
        [$base64UrlHeader, $base64UrlPayload, $base64UrlSignature] = $this->structureValidator->split($token);

        try {
            $header = $this->structureValidator->decodeHeader($base64UrlHeader);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        $this->headerValidator->validate($header, $this->algorithmDescriptor, $this->configuredAlgorithm);

        try {
            $payloadDocument = $this->structureValidator->decodePayloadDocument($base64UrlPayload);
        } catch (JsonException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        $signature = $this->structureValidator->decodeSignature($base64UrlSignature);

        try {
            $verified = $this->signatureStrategy->verify(
                $base64UrlHeader . '.' . $base64UrlPayload,
                $signature,
                $resolveVerificationKey($header),
                $this->algorithmDescriptor,
            );
        } catch (\Throwable $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }

        if (!$verified) {
            return false;
        }

        $payload = $payloadDocument['payload'];
        if (!$this->revocationValidator->validate($payload, $revocationStore, $requireJtiForRevocation)) {
            return false;
        }

        return $this->claimsValidator->validate(
            $payloadDocument['payload'],
            $clockSkew,
            $maxTokenAge,
            $requireIssuedAt,
            $requireExpiration,
            $payloadDocument['audienceIsObject'],
            $expectedIssuer,
            $expectedSubject,
            $expectedAudience,
        );
    }
}
