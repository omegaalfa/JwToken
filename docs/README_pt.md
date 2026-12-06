<p align="center"><img src="../.github/assets/jwtoken-banner.svg" alt="JwToken: JSON Web Tokens rigorosos para PHP 8.6+" width="100%"></p>

<h1 align="center">JwToken</h1>

<p align="center">Biblioteca PHP focada em segurança para assinatura, verificação e validação explícita de JWTs.</p>

<p align="center">
  <a href="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml"><img src="https://github.com/omegaalfa/jwtoken/actions/workflows/ci.yaml/badge.svg" alt="CI"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/github/license/omegaalfa/jwtoken" alt="Licença MIT"></a>
  <a href="../composer.json"><img src="https://img.shields.io/badge/PHP-8.6%2B-777BB4" alt="PHP 8.6 ou superior"></a>
</p>

O JwToken mantém explícitas a seleção do algoritmo, as fontes das chaves e a política de validação. Usa a API OpenSSL do PHP para criptografia assimétrica, opcionalmente Sodium para Ed25519, e preserva strings, arrays e booleanos nativos do PHP.

## Conteúdo

- [Recursos](#recursos)
- [Requisitos](#requisitos)
- [Instalação](#instalação)
- [Início rápido](#início-rápido)
- [Algoritmos](#algoritmos)
- [Configuração e rotação de chaves](#configuração-e-rotação-de-chaves)
- [Claims e validação](#claims-e-validação)
- [Revogação](#revogação)
- [Modelo de segurança](#modelo-de-segurança)
- [Benchmarks](#benchmarks)
- [Desenvolvimento](#desenvolvimento)
- [Documentação](#documentação)
- [Licença](#licença)

## Recursos

- Parsing JWS/JWT rigoroso, com Base64URL canônico e rejeição de propriedades JSON duplicadas.
- Validação explícita da família do algoritmo e do tipo da chave contra confusão de algoritmos.
- HMAC, RSA, RSA-PSS, ECDSA, Ed25519, Ed448 e EdDSA legado configurado explicitamente.
- Validação de `iss`, `aud`, `sub`, `iat`, `nbf`, `exp` e, opcionalmente, `jti`.
- Tolerância de relógio, idade máxima do token, mapas de rotação e stores de revogação configuráveis.
- Nenhuma descoberta remota de chaves: `jwk`, `jku`, `x5u` e `x5c` não são usados para resolver chaves.

### Arquitetura interna

A fachada pública continua sendo `Omegaalfa\\Jwtoken\\JwToken`. Os componentes
internos estão organizados em namespaces não públicos e marcados como
`@internal`:

- `Omegaalfa\\Jwtoken\\Algorithm`: descritores confiáveis e registro de algoritmos;
- `Omegaalfa\\Jwtoken\\Crypto`: estratégias criptográficas por família e factory;
- `Omegaalfa\\Jwtoken\\Keys`: repositório e cache limitado de chaves públicas validadas;
- `Omegaalfa\\Jwtoken\\Validation`: validação estrutural, do header, revogação,
  claims e pipeline de ordem fixa.

Aplicações devem depender da fachada, de `RevocationStoreInterface` e dos tipos
de stream públicos documentados, não das classes internas. A organização não
altera os 16 identificadores JOSE nem as garantias de assinatura e verificação.

## Requisitos

- PHP `^8.6`
- `ext-openssl`
- `psr/http-message` `^1.1 || ^2.0`
- `ext-sodium` opcional para Ed25519 e EdDSA legado configurado com Ed25519

Ed448 exige um provider OpenSSL 3 com suporte a Ed448. RSA-PSS exige a API OpenSSL do PHP 8.6 utilizada pelo pacote. A disponibilidade é verificada explicitamente; algoritmos indisponíveis não sofrem fallback silencioso.

O próximo major exige PHP `8.6` ou superior. `ext-openssl` é obrigatório;
`ext-sodium` é opcional na instalação e necessário apenas ao selecionar
`Ed25519` ou `EdDSA` legado configurado com `Ed25519`. Ed448 exige provider
OpenSSL 3 ativo. ML-DSA permanece intencionalmente sem suporte.

As classes internas nos namespaces `Algorithm`, `Crypto`, `Keys` e `Validation`
estão marcadas com `@internal` e não são pontos de extensão. Dependa apenas de
`JwToken`, dos contratos de revogação e dos tipos de stream documentados.

## Instalação

```bash
composer require omegaalfa/jwtoken
```

## Início rápido

```php
<?php

use Omegaalfa\Jwtoken\JwToken;

$secret = getenv('JWT_SECRET');
if ($secret === false) {
    throw new RuntimeException('JWT_SECRET precisa estar configurado.');
}

$jwt = new JwToken($secret, 'HS256');
$jwt->expectedIssuer = 'https://auth.example.com';
$jwt->expectedAudience = 'example-api';
$jwt->setClockSkew(30);

$token = $jwt->createToken([
    'sub' => 'usuario-123',
    'role' => 'editor',
    'iss' => 'https://auth.example.com',
    'aud' => 'example-api',
    'iat' => time(),
    'exp' => time() + 900,
]);

if (! $jwt->validateToken($token)) {
    throw new RuntimeException('Token inválido.');
}

$claims = $jwt->decodeToken($token);
```

`validateToken()` retorna `true` para um token válido e `false` para uma assinatura inválida. Tokens malformados ou não suportados lançam `InvalidArgumentException` com a mensagem genérica `Invalid token.`. `decodeToken()` retorna os claims decodificados como `array` e lança exceção quando o token é inválido. Mantenha o resultado da validação na fronteira de confiança antes de usar claims para autorização.

## Algoritmos

| Família | Identificadores | Requisitos |
| --- | --- | --- |
| HMAC | `HS256`, `HS384`, `HS512` | Segredos mínimos de 32, 48 e 64 bytes, respectivamente. |
| RSA | `RS256`, `RS384`, `RS512` | Chaves RSA de pelo menos 2048 bits. |
| RSA-PSS | `PS256`, `PS384`, `PS512` | Chaves RSA de pelo menos 2048 bits e parâmetros explícitos de salt. |
| ECDSA | `ES256`, `ES256K`, `ES384`, `ES512` | P-256, secp256k1, P-384 ou P-521 conforme o identificador. |
| Edwards | `Ed25519`, `Ed448` | Sodium para Ed25519; suporte Ed448 no OpenSSL 3 para Ed448. |
| Legado | `EdDSA` | Exige curva `Ed25519` ou `Ed448` configurada explicitamente. Prefira identificadores específicos em sistemas novos. |

ML-DSA-44 não está habilitado. Os metadados de chaves expostos pela API OpenSSL nativa do PHP não permitem vincular com segurança o algoritmo configurado ao conjunto exato de parâmetros ML-DSA; tamanhos de chave ou assinatura não são usados como substitutos.

## Configuração e rotação de chaves

Os caminhos das chaves assimétricas são fornecidos pelo construtor ou por setters específicos da família. Um `kid` no header protegido seleciona apenas um mapa configurado localmente; nunca dispara busca na rede.

```php
$jwt = new JwToken('', 'RS256');
$jwt->setRsaKeyPaths(
    ['primary' => '/secure/keys/signing-private.pem'],
    ['primary' => '/secure/keys/signing-public.pem'],
);

$token = $jwt->createToken(['sub' => 'usuario-123'], options: ['kid' => 'primary']);
```

Os setters disponíveis são `setHmacKeys()`, `setRsaKeyPaths()`, `setEd25519KeyPaths()`, `setEd448KeyPaths()` e `setEcKeyPaths()`. As propriedades públicas de caminho das chaves são legíveis, mas não podem ser alteradas após a construção.

## Claims e validação

| Política | API | Comportamento |
| --- | --- | --- |
| Emissor | `$expectedIssuer` | Valida `iss` quando configurado. |
| Audiência | `$expectedAudience` | Aceita somente string ou array JSON contendo apenas strings; objetos JSON e arrays com tipos mistos são rejeitados. |
| Sujeito | `$expectedSubject` | Valida `sub` quando configurado. |
| Tolerância de relógio | `setClockSkew(int)` | De 0 a 60 segundos; o padrão é 10. |
| Idade do token | `setMaxTokenAge(int)` | Limita a idade do claim `iat`; o padrão é um ano. |
| Revogação | `setRequireJtiForRevocation(bool)` | Exige `jti` válido quando a revogação está habilitada. |
| Expiração | `setRequireExpiration(bool)` | Exige `exp` durante a validação; o padrão é `false`. |

`createToken()` normaliza o payload para claims, valida timestamps e emite um JWT compacto assinado. Timestamps inválidos, algoritmos não suportados, chaves malformadas e claims inválidos falham explicitamente.

## Revogação

Injete qualquer implementação de `RevocationStoreInterface`:

```php
use Omegaalfa\Jwtoken\InMemoryRevocationStore;

$revoked = new InMemoryRevocationStore();
$revoked->add($jti);
$jwt->revocationStore = $revoked;
$jwt->setRequireJtiForRevocation(true);
```

O store incluído é em memória e indicado para uso local ao processo. Revogação persistente deve ser implementada pela aplicação.

## Modelo de segurança

A biblioteca rejeita `alg=none`, impõe limite de 8.192 bytes por token, limita offsets de timestamp, rejeita headers críticos desconhecidos e não confia em locais de chaves fornecidos pelo token. Ela é um componente de assinatura e validação, não um sistema completo de identidade, sessão ou autorização.

Consulte [SECURITY.md](SECURITY.md) e [SECURITY_BEST_PRACTICES.md](SECURITY_BEST_PRACTICES.md) antes da implantação. Este README não declara certificação nem auditoria externa.

## Benchmarks

O benchmark reproduzível está em [tools/benchmark-jwt.php](../tools/benchmark-jwt.php). Ele usa cinco amostras, 100 iterações por amostra, 20 iterações de aquecimento e payloads de 128, 1.024 e 4.096 bytes. Reporta mediana, p95 e operações por segundo; o custo de importação das chaves está incluído.

```bash
php tools/benchmark-jwt.php
```

O benchmark exige as capacidades OpenSSL/Sodium ativas para o conjunto completo. Execute-o no PHP e hardware-alvo; os resultados dependem do ambiente. A metodologia está descrita em [Arquitetura](ARCHITECTURE.md).

O benchmark local final em PHP 8.6 usou cinco amostras, 100 iterações e 20
aquecimentos. As medianas de verificação para payload de 128 bytes foram:
HS256 105,131 µs, RS256 181,256 µs, PS256 184,975 µs, ES256 241,325 µs,
ES256K 459,360 µs, ES384 701,014 µs, ES512 642,512 µs, Ed25519 168,856 µs,
Ed448 353,943 µs, EdDSA/Ed25519 170,201 µs e EdDSA/Ed448 344,715 µs. A tabela
completa está na documentação de prontidão; os valores são locais e não
constituem garantia de desempenho.

## Migração para o próximo major

Antes da atualização, leia [CHANGELOG.md](../CHANGELOG.md) e
[RELEASE_NOTES.md](../RELEASE_NOTES.md). As mudanças incompatíveis são:

- PHP `^8.6` é obrigatório; os caminhos de compatibilidade com PHP 8.4 e 8.5
  não são mantidos.
- `pathPrivateKey` e `pathPublicKey` continuam legíveis publicamente, mas não
  podem mais ser escritos publicamente; use o construtor e os métodos
  `set*KeyPaths()`.
- Classes em namespaces `@internal` não são API pública. Substitua imports
  diretos antigos pela fachada ou, apenas em ferramentas internas, pelos novos
  namespaces.
- `EdDSA` exige o quinto argumento confiável `Ed25519` ou `Ed448`; aplicações
  novas devem selecionar o identificador específico.
- Erros genéricos, Base64URL canônico, algoritmo exato e ausência de fallback
  para `kid` desconhecido são comportamentos intencionais.

Após a atualização, execute `composer validate --strict`, `composer test` e os
testes de integração da aplicação em PHP 8.6.

## Desenvolvimento

```bash
composer install
composer test
composer quality:stan
composer quality:cs
composer quality:mutation
```

Os workflows de CI do repositório definem as verificações suportadas. Execute benchmarks separadamente, pois dependem dos providers criptográficos e do material de chaves local.

## Documentação

- [Política de segurança](SECURITY.md)
- [Boas práticas de segurança](SECURITY_BEST_PRACTICES.md)
- [Relatório de prontidão para release](../RELEASE_READINESS_REPORT.md)
- [Arquitetura](ARCHITECTURE.md)
- [Guia de contribuição](CONTRIBUTING_JWT_IO.md)
- [Arquitetura](ARCHITECTURE.md)
- [Notas de release (inglês)](../RELEASE_NOTES.md)

## Licença

JwToken é distribuído sob a [Licença MIT](../LICENSE).
