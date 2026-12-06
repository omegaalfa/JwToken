<?php
declare(strict_types=1);

require dirname(__DIR__) . '/vendor/autoload.php';

use Omegaalfa\Jwtoken\JwToken;
use Omegaalfa\Jwtoken\Validation\TokenStructureValidator;

if (!extension_loaded('sodium')) {
    throw new RuntimeException('ext-sodium is required to benchmark the supported Ed25519 algorithm.');
}

$directory = sys_get_temp_dir() . '/jwtoken-benchmark-' . bin2hex(random_bytes(5));
mkdir($directory, 0700);
$keys = [];
$write = static function (string $name, string $contents) use ($directory): string {
    $path = $directory . '/' . $name;
    file_put_contents($path, $contents);
    return $path;
};
$rsa = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
openssl_pkey_export($rsa, $privatePem);
$details = openssl_pkey_get_details($rsa);
$keys['rsa'] = [$write('rsa-private.pem', $privatePem), $write('rsa-public.pem', $details['key'])];
foreach (['prime256v1', 'secp256k1', 'secp384r1', 'secp521r1'] as $curve) {
    $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => $curve]);
    openssl_pkey_export($ec, $privatePem);
    $details = openssl_pkey_get_details($ec);
    $keys[$curve] = [$write($curve . '-private.pem', $privatePem), $write($curve . '-public.pem', $details['key'])];
}
$sodiumPair = sodium_crypto_sign_keypair();
$keys['ed'] = [
    $write('ed-private.key', sodium_crypto_sign_secretkey($sodiumPair)),
    $write('ed-public.key', sodium_crypto_sign_publickey($sodiumPair)),
];
$ed448Key = defined('OPENSSL_KEYTYPE_ED448')
    ? openssl_pkey_new(['private_key_type' => constant('OPENSSL_KEYTYPE_ED448')])
    : false;
if (!$ed448Key instanceof OpenSSLAsymmetricKey) {
    throw new RuntimeException('The active OpenSSL provider must support Ed448 to run the complete algorithm benchmark.');
}
$ed448PrivatePem = '';
if (!openssl_pkey_export($ed448Key, $ed448PrivatePem)) {
    throw new RuntimeException('Unable to export the Ed448 benchmark private key.');
}
$ed448Details = openssl_pkey_get_details($ed448Key);
if (!is_array($ed448Details) || !is_string($ed448Details['key'] ?? null)) {
    throw new RuntimeException('Unable to export the Ed448 benchmark public key.');
}
$keys['ed448'] = [
    $write('ed448-private.pem', $ed448PrivatePem),
    $write('ed448-public.pem', $ed448Details['key']),
];

$configs = [
    'HS256' => [str_repeat('h', 32), '', ''], 'HS384' => [str_repeat('h', 48), '', ''], 'HS512' => [str_repeat('h', 64), '', ''],
    'RS256' => ['unused', ...$keys['rsa']], 'RS384' => ['unused', ...$keys['rsa']], 'RS512' => ['unused', ...$keys['rsa']],
    'PS256' => ['unused', ...$keys['rsa']], 'PS384' => ['unused', ...$keys['rsa']], 'PS512' => ['unused', ...$keys['rsa']],
    'ES256' => ['unused', ...$keys['prime256v1']], 'ES256K' => ['unused', ...$keys['secp256k1']],
    'ES384' => ['unused', ...$keys['secp384r1']], 'ES512' => ['unused', ...$keys['secp521r1']],
    'Ed25519' => ['unused', ...$keys['ed']], 'Ed448' => ['unused', ...$keys['ed448']],
    'EdDSA-Ed25519' => ['unused', ...$keys['ed'], 'Ed25519'],
    'EdDSA-Ed448' => ['unused', ...$keys['ed448'], 'Ed448'],
];
$algorithms = [];
foreach ($configs as $algorithm => $config) {
    [$secret, $private, $public] = $config;
    $curve = $config[3] ?? null;
    $configuredAlgorithm = str_starts_with($algorithm, 'EdDSA-') ? 'EdDSA' : $algorithm;
    $algorithms[$algorithm] = new JwToken($secret, $configuredAlgorithm, $private, $public, $curve);
}
$sizes = [128, 1024, 4096];
$repetitions = 5;
$iterations = 100;
$warmups = 20;
$median = static function (array $values): float {
    sort($values);
    return $values[intdiv(count($values), 2)];
};
$p95 = static function (array $values): float {
    sort($values);
    $index = max(0, (int) ceil(count($values) * 0.95) - 1);

    return $values[$index];
};
echo 'PHP=' . PHP_VERSION . '; OpenSSL=' . OPENSSL_VERSION_TEXT . '; sodium=' . SODIUM_LIBRARY_VERSION . '; repetitions=' . $repetitions . '; iterations=' . $iterations . '; warmups=' . $warmups . PHP_EOL;
echo "type,algorithm,payload_bytes,median_us_per_op,p95_batch_us_per_op,measured_ops_per_second\n";
$scan = new ReflectionMethod(TokenStructureValidator::class, 'assertNoDuplicateJsonProperties');
$scanValidator = new TokenStructureValidator();
foreach ($sizes as $size) {
    $claims = ['data' => str_repeat('a', $size), 'exp' => time() + 3600, 'iat' => time(), 'jti' => str_repeat('b', 32)];
    $scanJson = json_encode(['data' => str_repeat('a', $size)], JSON_THROW_ON_ERROR);
    $scanIterations = max(10, intdiv($iterations, max(1, intdiv($size, 4096))));
    $scanSamples = [];
    for ($sample = 0; $sample < $repetitions; ++$sample) {
        $start = hrtime(true);
        for ($i = 0; $i < $scanIterations; ++$i) {
            $scan->invoke($scanValidator, $scanJson);
        }
        $scanSamples[] = (hrtime(true) - $start) / $scanIterations;
    }
    $scanUs = $median($scanSamples) / 1000;
    $scanP95 = $p95($scanSamples) / 1000;
    $scanThroughput = count($scanSamples) * 1_000_000_000 / array_sum($scanSamples);
    echo sprintf("scanner,JSON,%d,%.3f,%.3f,%.1f\n", $size, $scanUs, $scanP95, $scanThroughput);

    foreach ($algorithms as $algorithm => $jwt) {
        for ($i = 0; $i < $warmups; ++$i) {
            $jwt->createToken($claims);
        }
        $signSamples = [];
        for ($sample = 0; $sample < $repetitions; ++$sample) {
            $start = hrtime(true);
            for ($i = 0; $i < $iterations; ++$i) {
                $token = $jwt->createToken($claims);
            }
            $signSamples[] = (hrtime(true) - $start) / $iterations;
        }
        $signUs = $median($signSamples) / 1000;
        $signP95 = $p95($signSamples) / 1000;
        $signThroughput = count($signSamples) * 1_000_000_000 / array_sum($signSamples);
        echo sprintf("sign,%s,%d,%.3f,%.3f,%.1f\n", $algorithm, $size, $signUs, $signP95, $signThroughput);
        $token = $jwt->createToken($claims);
        for ($i = 0; $i < $warmups; ++$i) {
            if (!$jwt->validateToken($token)) {
                throw new RuntimeException('Unexpected signature verification failure for ' . $algorithm . '.');
            }
        }
        $verifySamples = [];
        for ($sample = 0; $sample < $repetitions; ++$sample) {
            $start = hrtime(true);
            for ($i = 0; $i < $iterations; ++$i) {
                $jwt->validateToken($token);
            }
            $verifySamples[] = (hrtime(true) - $start) / $iterations;
        }
        $verifyUs = $median($verifySamples) / 1000;
        $verifyP95 = $p95($verifySamples) / 1000;
        $verifyThroughput = count($verifySamples) * 1_000_000_000 / array_sum($verifySamples);
        echo sprintf("verify,%s,%d,%.3f,%.3f,%.1f\n", $algorithm, $size, $verifyUs, $verifyP95, $verifyThroughput);
    }
}
foreach (glob($directory . '/*') ?: [] as $path) {
    unlink($path);
}
rmdir($directory);

