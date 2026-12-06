<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Validation;

use InvalidArgumentException;
use JsonException;

/** @internal Parser and structural validator for compact JWT tokens. */
final class TokenStructureValidator
{
    private const int MAX_TOKEN_LENGTH = 8_192;
    private const string GENERIC_VALIDATION_ERROR = 'Invalid token.';

    /**
     * @return array{0: string, 1: string, 2: string}
     */
    public function split(string $token): array
    {
        if ($token === '' || $token !== trim($token) || strlen($token) > self::MAX_TOKEN_LENGTH) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        [$header, $payload, $signature] = $parts;
        if ($signature === '') {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return [$header, $payload, $signature];
    }

    /**
     * @return array<string, mixed>
     * @throws JsonException
     */
    public function decodeHeader(string $segment): array
    {
        $headerJson = $this->baseDecode($segment);
        $this->assertNoDuplicateJsonProperties($headerJson);

        $decoded = json_decode($headerJson, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) {
            throw new JsonException('Invalid JWT header.');
        }

        /** @var array<string, mixed> $decoded */
        return $decoded;
    }

    /**
     * @return array<string, mixed>
     * @throws JsonException
     */
    public function decodePayload(string $segment): array
    {
        return $this->decodePayloadDocument($segment)['payload'];
    }

    /**
     * @return array{payload: array<string, mixed>, audienceIsObject: bool}
     * @throws JsonException
     */
    public function decodePayloadDocument(string $segment): array
    {
        $payload = $this->baseDecode($segment);
        if (!$this->assertNoDuplicateJsonProperties($payload)) {
            throw new JsonException('Payload inválido.');
        }

        $decoded = json_decode($payload, false, 512, JSON_THROW_ON_ERROR);
        if (!$decoded instanceof \stdClass) {
            throw new JsonException('Payload inválido.');
        }

        $audienceIsObject = property_exists($decoded, 'aud') && $decoded->aud instanceof \stdClass;
        $normalized = $this->normalizeJsonObject($decoded);

        return ['payload' => $normalized, 'audienceIsObject' => $audienceIsObject];
    }

    public function decodeSignature(string $segment): string
    {
        $signature = $this->baseDecode($segment);
        if ($signature === '') {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $signature;
    }

    private function baseDecode(string $data): string
    {
        if ($data === '' || strlen($data) % 4 === 1 || !preg_match('/^[A-Za-z0-9_-]+$/', $data)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $base64 = strtr($data, '-_', '+/');
        $padLength = (4 - (strlen($base64) % 4)) % 4;
        $decoded = base64_decode($base64 . str_repeat('=', $padLength), true);
        if ($decoded === false) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $canonical = rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=');
        if ($canonical !== $data) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        return $decoded;
    }

    private function assertNoDuplicateJsonProperties(string $json): bool
    {
        $rootOffset = strspn($json, " \t\r\n");
        $objectRoot = ($json[$rootOffset] ?? null) === '{';
        $offset = 0;

        try {
            $this->scanJsonValue($json, $offset, 0);
            $this->skipJsonWhitespace($json, $offset);
            if ($offset !== strlen($json)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            return $objectRoot;
        } catch (JsonException|InvalidArgumentException $exception) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR, 0, $exception);
        }
    }

    /**
     * @return array<string, mixed>
     */
    private function normalizeJsonObject(\stdClass $object): array
    {
        $normalized = [];
        foreach (get_object_vars($object) as $name => $value) {
            $normalized[$name] = $value instanceof \stdClass
                ? $this->normalizeJsonObject($value)
                : (is_array($value) ? $this->normalizeJsonArray($value) : $value);
        }

        return $normalized;
    }

    /**
     * @param array<mixed> $values
     * @return array<mixed>
     */
    private function normalizeJsonArray(array $values): array
    {
        foreach ($values as $index => $value) {
            $values[$index] = $value instanceof \stdClass
                ? $this->normalizeJsonObject($value)
                : (is_array($value) ? $this->normalizeJsonArray($value) : $value);
        }

        return $values;
    }

    private function scanJsonValue(string $json, int &$offset, int $depth): void
    {
        $this->skipJsonWhitespace($json, $offset);
        if ($depth > 512 || $offset >= strlen($json)) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }

        $character = $json[$offset];
        if ($character === '{') {
            $this->scanJsonObject($json, $offset, $depth + 1);
            return;
        }
        if ($character === '[') {
            $this->scanJsonArray($json, $offset, $depth + 1);
            return;
        }
        if ($character === '"') {
            $this->readJsonString($json, $offset);
            return;
        }

        $start = $offset;
        while ($offset < strlen($json) && !str_contains(",]} \t\r\n", $json[$offset])) {
            $offset++;
        }
        if ($offset === $start) {
            throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
        }
    }

    private function scanJsonObject(string $json, int &$offset, int $depth): void
    {
        $offset++;
        $names = [];
        $this->skipJsonWhitespace($json, $offset);
        if (($json[$offset] ?? null) === '}') {
            $offset++;
            return;
        }

        while (true) {
            $this->skipJsonWhitespace($json, $offset);
            if (($json[$offset] ?? null) !== '"') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }

            $name = $this->readJsonString($json, $offset);
            if (array_key_exists($name, $names)) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $names[$name] = true;

            $this->skipJsonWhitespace($json, $offset);
            if (($json[$offset] ?? null) !== ':') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $offset++;
            $this->scanJsonValue($json, $offset, $depth);
            $this->skipJsonWhitespace($json, $offset);

            $delimiter = $json[$offset] ?? null;
            if ($delimiter === '}') {
                $offset++;
                return;
            }
            if ($delimiter !== ',') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $offset++;
        }
    }

    private function scanJsonArray(string $json, int &$offset, int $depth): void
    {
        $offset++;
        $this->skipJsonWhitespace($json, $offset);
        if (($json[$offset] ?? null) === ']') {
            $offset++;
            return;
        }

        while (true) {
            $this->scanJsonValue($json, $offset, $depth);
            $this->skipJsonWhitespace($json, $offset);
            $delimiter = $json[$offset] ?? null;
            if ($delimiter === ']') {
                $offset++;
                return;
            }
            if ($delimiter !== ',') {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
            $offset++;
        }
    }

    private function readJsonString(string $json, int &$offset): string
    {
        $start = $offset;
        $offset++;
        while ($offset < strlen($json)) {
            $character = $json[$offset++];
            if ($character === '"') {
                $literal = substr($json, $start, $offset - $start);
                $decoded = json_decode($literal, true, 1, JSON_THROW_ON_ERROR);
                if (!is_string($decoded)) {
                    throw new JsonException('Invalid JSON string.');
                }

                return $decoded;
            }
            if ($character === '\\') {
                if ($offset >= strlen($json)) {
                    throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
                }
                $offset += $json[$offset] === 'u' ? 5 : 1;
                continue;
            }
            if (ord($character) < 0x20) {
                throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
            }
        }

        throw new InvalidArgumentException(self::GENERIC_VALIDATION_ERROR);
    }

    private function skipJsonWhitespace(string $json, int &$offset): void
    {
        while ($offset < strlen($json) && str_contains(" \t\r\n", $json[$offset])) {
            $offset++;
        }
    }
}
