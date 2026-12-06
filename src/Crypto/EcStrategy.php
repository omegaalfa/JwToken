<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Crypto;

use InvalidArgumentException;
use JsonException;
use OpenSSLAsymmetricKey;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Keys\PublicKeyRepository;

use function openssl_sign;
use function openssl_verify;

/** @internal ECDSA strategy for the configured, exact JOSE curve and digest. */
final class EcStrategy implements SignatureStrategy
{
    public function sign(string $data, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): string
    {
        $parameters = $this->parameters($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey || !PublicKeyRepository::supports($key, $algorithm, true)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $derSignature = '';
        if (!openssl_sign($data, $derSignature, $key, $parameters['hash'])) {
            throw new JsonException('Failed to generate token signature.');
        }

        return $this->derToJoseSignature($derSignature, $parameters);
    }

    public function verify(string $data, string $signature, string|OpenSSLAsymmetricKey $key, AlgorithmDescriptor $algorithm): bool
    {
        $parameters = $this->parameters($algorithm);
        if (!$key instanceof OpenSSLAsymmetricKey || !PublicKeyRepository::supports($key, $algorithm, false)) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $derSignature = $this->joseToDerSignature($signature, $parameters);
        $result = openssl_verify($data, $derSignature, $key, $parameters['hash']);
        if ($result === -1 || $result === false) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $result === 1;
    }

    /**
     * @return array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string}
     */
    public function parameters(AlgorithmDescriptor $descriptor): array
    {
        if ($descriptor->family !== AlgorithmFamily::Ec
            || $descriptor->backend !== 'ec'
            || $descriptor->opensslHash === null
            || $descriptor->curve === null
            || $descriptor->componentBytes === null
            || $descriptor->signatureBytes === null
            || $descriptor->orderHex === null
        ) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return [
            'hash' => $descriptor->opensslHash,
            'curve' => $descriptor->curve,
            'componentBytes' => $descriptor->componentBytes,
            'signatureBytes' => $descriptor->signatureBytes,
            'orderHex' => $descriptor->orderHex,
        ];
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    private function validateEcComponent(string $component, array $parameters): void
    {
        if (
            strlen($component) !== $parameters['componentBytes']
            || $component === str_repeat("\0", $parameters['componentBytes'])
            || $component
                |> bin2hex(...)
                |> strtoupper(...)
                |> (static fn ($x) => strcmp($x, $parameters['orderHex'])) >= 0
        ) {
            throw new InvalidArgumentException('Invalid token.');
        }
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    public function derToJoseSignature(string $der, array $parameters): string
    {
        $length = strlen($der);
        $offset = 0;
        if ($length < 2 || ord($der[$offset++]) !== 0x30) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $sequenceLength = $this->readDerLength($der, $offset, $length);
        if ($sequenceLength !== $length - $offset) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $r = $this->readDerInteger($der, $offset, $length, $parameters);
        $s = $this->readDerInteger($der, $offset, $length, $parameters);
        if ($offset !== $length) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $r . $s;
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    public function joseToDerSignature(string $jose, array $parameters): string
    {
        if (strlen($jose) !== $parameters['signatureBytes']) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $r = substr($jose, 0, $parameters['componentBytes']);
        $s = substr($jose, $parameters['componentBytes'], $parameters['componentBytes']);
        $this->validateEcComponent($r, $parameters);
        $this->validateEcComponent($s, $parameters);

        $r = ltrim($r, "\0");
        $s = ltrim($s, "\0");
        if ((ord($r[0]) & 0x80) !== 0) {
            $r = "\0" . $r;
        }
        if ((ord($s[0]) & 0x80) !== 0) {
            $s = "\0" . $s;
        }

        $body = "\x02" . $this->encodeDerLength(strlen($r)) . $r
            . "\x02" . $this->encodeDerLength(strlen($s)) . $s;

        return "\x30" . $this->encodeDerLength(strlen($body)) . $body;
    }

    /**
     * @param array{hash: int, curve: string, componentBytes: int, signatureBytes: int, orderHex: string} $parameters
     */
    private function readDerInteger(string $der, int &$offset, int $limit, array $parameters): string
    {
        if ($offset >= $limit || ord($der[$offset++]) !== 0x02) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $integerLength = $this->readDerLength($der, $offset, $limit);
        if ($integerLength < 1 || $integerLength > $parameters['componentBytes'] + 1 || $offset + $integerLength > $limit) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $integer = substr($der, $offset, $integerLength);
        $offset += $integerLength;
        $firstByte = ord($integer[0]);
        if ($firstByte === 0) {
            if ($integerLength === 1 || (ord($integer[1]) & 0x80) === 0) {
                throw new InvalidArgumentException('Invalid token.');
            }
            $integer = substr($integer, 1);
        } elseif (($firstByte & 0x80) !== 0) {
            throw new InvalidArgumentException('Invalid token.');
        }

        if (strlen($integer) > $parameters['componentBytes']) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $component = str_repeat("\0", $parameters['componentBytes'] - strlen($integer)) . $integer;
        $this->validateEcComponent($component, $parameters);

        return $component;
    }

    private function readDerLength(string $der, int &$offset, int $limit): int
    {
        if ($offset >= $limit) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $firstByte = ord($der[$offset++]);
        if ($firstByte < 0x80) {
            return $firstByte;
        }

        $octets = $firstByte & 0x7f;
        if ($octets === 0 || $octets > 4 || $offset + $octets > $limit || ord($der[$offset]) === 0) {
            throw new InvalidArgumentException('Invalid token.');
        }

        $value = 0;
        for ($index = 0; $index < $octets; $index++) {
            $byte = ord($der[$offset++]);
            if ($value > intdiv(PHP_INT_MAX - $byte, 256)) {
                throw new InvalidArgumentException('Invalid token.');
            }
            $value = ($value * 256) + $byte;
        }

        if ($value < 0x80 || $value > $limit - $offset) {
            throw new InvalidArgumentException('Invalid token.');
        }

        return $value;
    }

    private function encodeDerLength(int $length): string
    {
        if ($length < 0) {
            throw new InvalidArgumentException('Invalid token.');
        }

        if ($length < 0x80) {
            return chr($length);
        }

        $bytes = '';
        for ($remaining = $length; $remaining > 0; $remaining = intdiv($remaining, 256)) {
            $bytes = chr($remaining & 0xff) . $bytes;
        }

        return chr(0x80 | strlen($bytes)) . $bytes;
    }
}
