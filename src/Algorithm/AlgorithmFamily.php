<?php

declare(strict_types=1);

namespace Omegaalfa\Jwtoken\Algorithm;

/** @internal Internal algorithm-family discriminator. */
enum AlgorithmFamily: string
{
    case Hmac = 'HMAC';
    case Rsa = 'RSA';
    case RsaPss = 'RSA-PSS';
    case Ec = 'EC';
    case Ed25519 = 'Ed25519';
    case Ed448 = 'Ed448';
    case EdDsa = 'EdDSA';
    case Unknown = 'UNKNOWN';
}
