<?php

declare(strict_types=1);

use Omegaalfa\Jwtoken\Algorithm\AlgorithmDescriptor;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmFamily;
use Omegaalfa\Jwtoken\Algorithm\AlgorithmRegistry;
use Omegaalfa\Jwtoken\Crypto\Ed25519Strategy;
use Omegaalfa\Jwtoken\Crypto\Ed448Strategy;
use Omegaalfa\Jwtoken\Crypto\EcStrategy;
use Omegaalfa\Jwtoken\Crypto\HmacStrategy;
use Omegaalfa\Jwtoken\Crypto\RsaPssStrategy;
use Omegaalfa\Jwtoken\Crypto\RsaStrategy;
use Omegaalfa\Jwtoken\Crypto\SignatureStrategyFactory;
use PHPUnit\Framework\TestCase;

final class SignatureStrategyFactoryTest extends TestCase
{
    public function testFactoryAlwaysReturnsTheStrategyForEveryConfiguredFamily(): void
    {
        $cases = [
            ['HS256', null, HmacStrategy::class],
            ['RS256', null, RsaStrategy::class],
            ['PS256', null, RsaPssStrategy::class],
            ['ES256', null, EcStrategy::class],
            ['Ed25519', null, Ed25519Strategy::class],
            ['Ed448', null, Ed448Strategy::class],
            ['EdDSA', 'Ed25519', Ed25519Strategy::class],
            ['EdDSA', 'Ed448', Ed448Strategy::class],
        ];

        foreach ($cases as [$identifier, $curve, $expectedStrategy]) {
            self::assertInstanceOf(
                $expectedStrategy,
                SignatureStrategyFactory::for(AlgorithmRegistry::resolve($identifier, $curve)),
            );
        }
    }

    public function testFactoryRejectsDescriptorsThatCannotSelectAConfiguredStrategy(): void
    {
        $descriptors = [
            new AlgorithmDescriptor('EdDSA', AlgorithmFamily::EdDsa, 'configured', curve: 'unsupported'),
            new AlgorithmDescriptor('future', AlgorithmFamily::Unknown, 'unknown'),
        ];

        foreach ($descriptors as $descriptor) {
            try {
                SignatureStrategyFactory::for($descriptor);
                self::fail('A descriptor without a configured strategy must be rejected.');
            } catch (InvalidArgumentException $exception) {
                self::assertNotSame('', $exception->getMessage());
            }
        }
    }
}
