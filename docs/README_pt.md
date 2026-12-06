# JwToken

JwToken é uma biblioteca PHP para assinatura, verificação e validação explícita de Claims Sets JWT.

<p>
  <a href="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml"><img src="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/github/license/omegaalfa/jwtoken" alt="Licença MIT"></a>
  <a href="../composer.json"><img src="https://img.shields.io/badge/PHP-8.6%2B-777BB4" alt="PHP 8.6 ou superior"></a>
  <a href="https://packagist.org/packages/omegaalfa/jwtoken"><img src="https://img.shields.io/packagist/v/omegaalfa/jwtoken.svg" alt="Última versão estável"></a>
  <a href="https://packagist.org/packages/omegaalfa/jwtoken"><img src="https://img.shields.io/packagist/dm/omegaalfa/jwtoken.svg" alt="Downloads mensais"></a>
</p>

[English](../README.md)

## Conteúdo

- [Recursos](#recursos)
- [Requisitos e instalação](#requisitos)
- [Início rápido](#início-rápido)
- [Identificadores JOSE](#identificadores-jose-suportados)
- [Configuração e rotação de chaves](#configuração-e-rotação-de-chaves)
- [Claims e revogação](#claims-e-políticas-de-validação)
- [Modelo de segurança](#modelo-de-segurança)
- [Benchmarks](#benchmarks)
- [Migração e desenvolvimento](#migração-para-200)

A biblioteca mantém explícitas a seleção do algoritmo, as fontes das chaves e as políticas de validação. Usa a API OpenSSL nativa do PHP para algoritmos assimétricos e Sodium para Ed25519 quando essa extensão está disponível.

## Recursos

- Parsing rigoroso de JWS compacto, com Base64URL canônico sem padding e rejeição de propriedades duplicadas.
- Validação exata da família do algoritmo, do tipo da chave e do tamanho da assinatura, sem fallback criptográfico.
- HMAC, RSA, RSA-PSS, ECDSA, Ed25519, Ed448 e EdDSA legado configurado explicitamente.
- Políticas configuráveis para emissor, audiência, sujeito, claims temporais e revogação.
- Mapas locais de rotação por `kid` e cache limitado de chaves públicas por instância; headers nunca selecionam chaves remotas ou embutidas.

## Requisitos

- PHP `^8.6`
- `ext-openssl`
- `psr/http-message` `^2.0`
- `ext-sodium` somente para `Ed25519` ou `EdDSA` legado configurado com `Ed25519`

Nenhuma biblioteca criptográfica de terceiros é necessária. `psr/http-message` é uma dependência de runtime obrigatória para os tipos de stream documentados; não é um backend criptográfico.

Ed448 exige um provider OpenSSL 3 ativo. RSA-PSS usa a API OpenSSL nativa do PHP 8.6, com digest, MGF1 e salt explícitos. ES256K também depende do provider ativo e da política criptográfica para secp256k1. Backends indisponíveis falham explicitamente; não há fallback para outro algoritmo.

ML-DSA não é suportado. Os metadados expostos pelo OpenSSL do PHP ainda não fornecem uma identificação confiável e exata do conjunto de parâmetros ML-DSA para esta biblioteca.

## Instalação

```bash
composer require omegaalfa/jwtoken
```

## Início rápido

Este exemplo usa HS256 e pode ser executado em um projeto instalado pelo Composer:

```php
<?php
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Omegaalfa\Jwtoken\JwToken;

$jwt = new JwToken(random_bytes(32), 'HS256');
$jwt->expectedIssuer = 'https://auth.example.com';
$jwt->expectedAudience = 'example-api';
$token = $jwt->createToken(['iss' => 'https://auth.example.com', 'aud' => 'example-api', 'sub' => 'usuario-123']);

if (!$jwt->validateToken($token)) {
    throw new RuntimeException('Token inválido.');
}

$claims = $jwt->decodeToken($token);
```

`validateToken()` retorna `true` para um token válido e `false` para uma assinatura criptograficamente inválida ou uma política de claims não satisfeita. Entrada malformada ou não suportada lança `InvalidArgumentException` com a mensagem genérica `Invalid token.`. `decodeToken()` retorna o Claims Set como array e lança exceção quando o token compacto é malformado; ele não verifica a assinatura e nunca deve substituir `validateToken()` em uma fronteira de autenticação ou autorização.

O segredo do início rápido é gerado apenas para o processo do exemplo. Em produção, carregue um segredo persistente e de alta entropia a partir de um secret manager ou de um armazenamento protegido de ambiente/configuração; não o gere novamente a cada requisição.

## Identificadores JOSE suportados

A biblioteca suporta 16 identificadores JOSE em 17 configurações de algoritmo. `EdDSA` é um identificador legado com duas opções de curva configuradas explicitamente.

| Identificador | Backend e parâmetros | Requisitos de chave e assinatura |
| --- | --- | --- |
| `HS256` | HMAC-SHA-256 | Segredo de pelo menos 32 bytes; MAC bruto de 32 bytes |
| `HS384` | HMAC-SHA-384 | Segredo de pelo menos 48 bytes; MAC bruto de 48 bytes |
| `HS512` | HMAC-SHA-512 | Segredo de pelo menos 64 bytes; MAC bruto de 64 bytes |
| `RS256` | RSA PKCS#1 v1.5 com SHA-256 | Chave RSA de pelo menos 2048 bits |
| `RS384` | RSA PKCS#1 v1.5 com SHA-384 | Chave RSA de pelo menos 2048 bits |
| `RS512` | RSA PKCS#1 v1.5 com SHA-512 | Chave RSA de pelo menos 2048 bits |
| `PS256` | RSA-PSS, SHA-256, MGF1-SHA-256, salt de 32 bytes | Chave RSA de pelo menos 2048 bits |
| `PS384` | RSA-PSS, SHA-384, MGF1-SHA-384, salt de 48 bytes | Chave RSA de pelo menos 2048 bits |
| `PS512` | RSA-PSS, SHA-512, MGF1-SHA-512, salt de 64 bytes | Chave RSA de pelo menos 2048 bits |
| `ES256` | ECDSA P-256 com SHA-256 | Chave EC PEM; assinatura JOSE de 64 bytes |
| `ES256K` | ECDSA secp256k1 com SHA-256 | Chave EC PEM; assinatura JOSE de 64 bytes |
| `ES384` | ECDSA P-384 com SHA-384 | Chave EC PEM; assinatura JOSE de 96 bytes |
| `ES512` | ECDSA P-521 com SHA-512 | Chave EC PEM; assinatura JOSE de 132 bytes |
| `Ed25519` | Ed25519 nativo via Sodium | Chave secreta bruta de 64 bytes, pública de 32 bytes e assinatura de 64 bytes |
| `Ed448` | Ed448 puro nativo via OpenSSL 3, contexto vazio | Chave PEM e assinatura de 114 bytes |
| `EdDSA` | Legado; configurado explicitamente como `Ed25519` ou `Ed448` | Usa somente a curva selecionada; sem inferência ou fallback |

As assinaturas ECDSA usam a conversão DER-JOSE limitada da biblioteca e validação exata da curva. Assinaturas matematicamente válidas high-S e low-S são aceitas sem normalização. Para aplicações novas, prefira `Ed25519` ou `Ed448` ao identificador legado `EdDSA`.

## Configuração e rotação de chaves

A fachada pública é `Omegaalfa\Jwtoken\JwToken`:

```php
new JwToken(
    string $secretKey,
    string $algorithm = 'HS256',
    string $pathPrivateKey = '',
    string $pathPublicKey = '',
    ?string $edDsaCurve = null,
)
```

Para algoritmos assimétricos, os caminhos do construtor devem existir e conter chaves compatíveis. `setRsaKeyPaths()`, `setEcKeyPaths()`, `setEd448KeyPaths()` e `setEd25519KeyPaths()` configuram mapas locais de `kid` depois que uma configuração-base válida foi criada. `setHmacKeys()` configura chaves de rotação HMAC.

Ao assinar, passe `kid` pelo array `options` de `createToken()`. Na verificação, o `kid` protegido pode selecionar apenas uma entrada local configurada. Valores desconhecidos ou malformados falham de forma fechada; nunca são interpretados como caminhos, URLs ou material de chave. Alterar um mapa limpa o cache da instância. Clones mantêm o cache isolado.

As propriedades públicas dos caminhos continuam legíveis, mas não podem mais ser escritas publicamente na versão 2.0.0. Chaves privadas nunca entram no cache de chaves públicas.

Este exemplo completo gera material RSA temporário para demonstração, assina com um `kid` configurado, valida o token e remove os arquivos. Em produção, use arquivos persistentes e protegidos ou uma integração própria de gerenciamento de chaves em vez de gerar chaves durante a execução.

```php
<?php
declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use Omegaalfa\Jwtoken\JwToken;

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
if (!$key instanceof OpenSSLAsymmetricKey || !openssl_pkey_export($key, $privatePem)) {
    throw new RuntimeException('Não foi possível criar a chave RSA temporária.');
}
$details = openssl_pkey_get_details($key);
$publicPem = is_array($details) && is_string($details['key'] ?? null) ? $details['key'] : null;
if ($publicPem === null) {
    throw new RuntimeException('Não foi possível exportar a chave pública RSA temporária.');
}
$privatePath = tempnam(sys_get_temp_dir(), 'jwtoken-private-');
$publicPath = tempnam(sys_get_temp_dir(), 'jwtoken-public-');
if (!is_string($privatePath) || !is_string($publicPath)) {
    throw new RuntimeException('Não foi possível criar os caminhos temporários.');
}
file_put_contents($privatePath, $privatePem);
file_put_contents($publicPath, $publicPem);

try {
    $jwt = new JwToken('', 'RS256', $privatePath, $publicPath);
    $jwt->setRsaKeyPaths(['primary' => $privatePath], ['primary' => $publicPath]);
    $token = $jwt->createToken(['sub' => 'exemplo-assimetrico'], options: ['kid' => 'primary']);
    if (!$jwt->validateToken($token)) {
        throw new RuntimeException('O token RSA temporário não foi validado.');
    }
} finally {
    unlink($privatePath);
    unlink($publicPath);
}
```

## Claims e políticas de validação

| Política | API pública | Comportamento |
| --- | --- | --- |
| Emissor | `$expectedIssuer` | Exige `iss` string exato quando configurado. |
| Sujeito | `$expectedSubject` | Exige `sub` string exato quando configurado. |
| Audiência | `$expectedAudience` | Aceita uma string ou array JSON contendo somente strings; objetos e arrays mistos são rejeitados. |
| Tolerância de relógio | `setClockSkew(int $seconds)` | Aceita 0–60 segundos; padrão 10. |
| Idade máxima | `setMaxTokenAge(int $seconds)` | Exige `iat` e rejeita tokens mais antigos; mínimo 60 segundos. |
| Expiração | `setRequireExpiration(bool $required)` | Exige `exp` quando habilitado; padrão `false`. |
| Revogação | `setRequireJtiForRevocation(bool $required)` | Exige `jti` válido quando há store e a opção está habilitada. |

Quando presentes, `exp`, `nbf` e `iat` devem ser NumericDates inteiros. Com um store de revogação configurado, um `jti` explicitamente presente que não seja uma string de 16–128 caracteres é rejeitado. O pipeline valida estrutura, header, payload, assinatura, revogação e claims nessa ordem fixa.

`createToken()` adiciona `exp`, `iat` e `jti` ausentes, preserva valores fornecidos válidos, valida timestamps e emite um JWT compacto assinado.

## Revogação

`RevocationStoreInterface` pode ser implementada pela aplicação. O store incluído é local ao processo:

```php
<?php
declare(strict_types=1);

use Omegaalfa\Jwtoken\InMemoryRevocationStore;
use Omegaalfa\Jwtoken\JwToken;

$jti = 'revoked-token-0001';
$jwt = new JwToken(random_bytes(32), 'HS256');
$token = $jwt->createToken(['jti' => $jti]);
$jwt->revocationStore = new InMemoryRevocationStore([$jti]);
$jwt->setRequireJtiForRevocation(true);

if ($jwt->validateToken($token)) {
    throw new RuntimeException('A revogação não foi aplicada.');
}
```

Use uma implementação própria para revogação persistente ou distribuída. O segredo do exemplo é local ao processo e não deve ser usado como armazenamento de chave em produção. A biblioteca não oferece prevenção de replay, rate limiting, gerenciamento de identidade ou decisões de autorização.

## Modelo de segurança

A biblioteca rejeita variantes de `alg=none`, headers que trocam a família criptográfica, declarações `crit` não suportadas, Base64URL não canônico, propriedades JSON duplicadas, locais de chave fornecidos pelo token (`jwk`, `jku`, `x5u`, `x5c`) e fallback para `kid` desconhecido. Impõe limite de 8.192 bytes por token compacto e normaliza falhas de validação malformadas para um erro genérico.

Os namespaces internos `Algorithm`, `Crypto`, `Keys` e `Validation` são marcados com `@internal` e não são pontos de extensão. Não é declarada certificação externa nem garantia de segurança independente.

Leia [SECURITY.md](SECURITY.md) e [SECURITY_BEST_PRACTICES.md](SECURITY_BEST_PRACTICES.md) antes da implantação.

## Benchmarks

O benchmark reproduzível está em [tools/benchmark-jwt.php](../tools/benchmark-jwt.php):

```bash
php tools/benchmark-jwt.php
```

Ele roda no PHP 8.6 com cinco amostras, 100 iterações por amostra, 20 aquecimentos e payloads de 128, 1.024 e 4.096 bytes. Reporta medianas de assinatura e verificação, valores p95 das amostras e operações por segundo para os 16 identificadores, incluindo as duas configurações explícitas de EdDSA. As amostras de verificação usam cache aquecido; o script não publica uma medição separada de cache frio/importação.

As medianas de verificação abaixo vieram de uma execução local para payload de 128 bytes em PHP 8.6.0, OpenSSL 3.5.5 e Sodium 1.0.18:

| Identificador | Mediana µs/op |
| --- | ---: |
| HS256 | 105,513 |
| HS384 | 104,709 |
| HS512 | 104,744 |
| RS256 | 183,526 |
| RS384 | 183,637 |
| RS512 | 182,174 |
| PS256 | 189,807 |
| PS384 | 187,061 |
| PS512 | 191,238 |
| ES256 | 279,325 |
| ES256K | 481,092 |
| ES384 | 686,512 |
| ES512 | 636,460 |
| Ed25519 | 169,857 |
| Ed448 | 343,903 |
| EdDSA (`Ed25519` / `Ed448`) | 168,207 / 348,661 |

São medições locais, não garantias de desempenho. A geração das chaves e o ambiente do benchmark podem alterar os resultados.

## Migração para 2.0.0

- PHP `^8.6` é obrigatório; os caminhos de compatibilidade com PHP 8.4 e 8.5 não são mantidos.
- `pathPrivateKey` e `pathPublicKey` continuam legíveis, mas não podem mais ser escritos publicamente. Use o construtor ou setters específicos.
- As classes internas nos namespaces `Algorithm`, `Crypto`, `Keys` e `Validation` não são pontos de extensão pública.
- `EdDSA` legado exige que o quinto argumento do construtor seja exatamente `Ed25519` ou `Ed448`. Para aplicações novas, prefira o identificador específico.
- A validação é mais estrita para Base64URL canônico, algoritmo exato, JSON, `kid`, headers críticos e políticas de revogação.
- Aplicações que chamam `setMaxTokenAge()` devem emitir tokens com `iat`. `exp` pode ser tornado obrigatório com `setRequireExpiration(true)`.

Leia [CHANGELOG.md](../CHANGELOG.md) e [RELEASE_NOTES.md](../RELEASE_NOTES.md), depois execute:

```bash
composer validate --strict
composer test
```

## Desenvolvimento

```bash
composer install
composer test
composer quality:stan
composer quality:cs
composer quality
composer validate --strict
composer audit
```

Mutation testing está disponível em `composer quality:mutation`, mas permanece separado do comando normal de qualidade.

## Documentação

- [Política de segurança](SECURITY.md)
- [Boas práticas de segurança](SECURITY_BEST_PRACTICES.md)
- [Arquitetura](ARCHITECTURE.md)
- [Notas de release](../RELEASE_NOTES.md)
- [Changelog](../CHANGELOG.md)

## Licença

JwToken é distribuído sob a [Licença MIT](../LICENSE), conforme declarado em `composer.json` e `LICENSE`.
