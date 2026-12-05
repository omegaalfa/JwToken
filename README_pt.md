# JwToken

![PHP 8.4+](https://img.shields.io/badge/php-8.4%2B-777777?style=flat-square) ![Licença MIT](https://img.shields.io/badge/licença-MIT-blue?style=flat-square) ![Auditoria de Segurança](https://img.shields.io/badge/segurança-auditada-green?style=flat-square) ![RFC 7515/7519](https://img.shields.io/badge/RFC%207515%20%2F%207519-endurecido-blue?style=flat-square)

JwToken é uma biblioteca PHP pronta para produção que assina, valida e rotaciona tokens JWT com validações rigorosas de claims e tratamento claro dos erros.

> ✅ **Auditoria de segurança realizada** – Parsing JWS/JWT revisado contra RFC 7515, com validação estrita de algoritmo, headers e Base64URL.

## Por que usar o JwToken?

| Pilar | Benefício imediato |
 | --- | --- |
| **Validação robusta** | `exp`, `nbf`, `iat`, `iss` e `aud` são verificados com tolerância de clock configurável. |
| **Criptografia versátil** | Suporta HS256/384/512, RS256/384/512, PS256/PS384/PS512 (RSA-PSS), ES256/ES256K/ES384/ES512 (ECDSA P-256/secp256k1/P-384/P-521), Ed25519, Ed448 e o identificador legado EdDSA com curva configurada explicitamente. |
| **Revogação nativa** | `jti` somado a `RevocationStoreInterface` permite bloquear tokens roubados. |
| **Observabilidade** | Exceções específicas tornam fácil mapear falhas para métricas ou alertas.

> **Status pós-quântico:** ML-DSA-44 ainda não é suportado. O OpenSSL 3.5.5 executa operações ML-DSA, mas a API nativa OpenSSL do PHP retorna tipo desconhecido (`type = -1`) para ML-DSA-44, -65 e -87. O JwToken não consegue vincular com segurança a configuração ML-DSA-44 ao conjunto exato da chave usando os metadados expostos pelo PHP; nenhum identificador ML-DSA está habilitado. Consulte [MLDSA44_IMPLEMENTATION_REPORT.md](MLDSA44_IMPLEMENTATION_REPORT.md).

## Instalação

 ```bash
 composer require omegaalfa/jwtoken
 ```

## Exemplo básico (HS256)

Este trecho gera um token, define o `kid` opcional e valida `issuer`/`audience`.

 ```php
 use Omegaalfa\Jwtoken\JwToken;

 $secret = getenv('JWT_SECRET');
 if ($secret === false) {
     throw new RuntimeException('Configure a variável JWT_SECRET');
 }

 $jwt = new JwToken($secret, 'HS256');
 $jwt->expectedIssuer = 'https://auth.example.com';
 $jwt->expectedAudience = 'example-api';
 $jwt->setClockSkew(45);

 $payload = [
     'sub' => 'usuario-123',
     'nome' => 'Marta',
     'email' => 'marta@example.com',
     'role' => 'editor',
     'iat' => time(),
     'exp' => time() + 900,
 ];

 $token = $jwt->createToken($payload);

 if ($jwt->validateToken($token)) {
     $claims = $jwt->decodeToken($token);
     printf("Token válido para %s (%s)\n", $claims['nome'], $claims['sub']);
 }
 ```

## Modelo de validação por claims

Utilize este bloco em middlewares para uniformizar checagens de token e autorização.

 ```php
 try {
     $jwt->expectedIssuer = 'https://auth.example.com';
     $jwt->expectedAudience = 'example-api';
     $jwt->setClockSkew(60);

     if (! $jwt->validateToken($tokenDoCabecalho)) {
         throw new RuntimeException('Token inválido');
     }

     $subject = $jwt->decodeToken($tokenDoCabecalho);
     if ($subject['role'] !== 'admin') {
         throw new RuntimeException('acesso negado');
     }
 } catch (Exception $ex) {
     // transforme em 401/403 conforme o caso
 }
 ```

## Referência de claims

| Claim | Significado |
 | --- | --- |
| `exp` | Data de expiração; tokens não são aceitos após esse timestamp. |
| `nbf` | Not before; impede uso antecipado. |
| `iat` | Issued-at; combine com `setClockSkew()` para drift. |
| `iss` | Issuer; precisa casar com `expectedIssuer`. |
| `aud` | Audience; precisa casar com `expectedAudience`. |
| `jti` | JWT ID; gerado quando ausente e usado para revogação. |

## Validação do header JOSE e Base64URL

`validateToken()` aplica controles estritos antes de verificar a assinatura:

- `alg` deve existir, nunca pode ser `none` e deve coincidir exatamente com o algoritmo configurado.
- A configuração mantém a normalização histórica de capitalização por compatibilidade, mas o `alg` recebido no JOSE é comparado estritamente e deve usar a capitalização oficial.
- `typ` deve ser `JWT`.
- Nomes de propriedades JSON duplicados são rejeitados no header JOSE e no payload JWT, inclusive quando equivalentes após escapes Unicode JSON.
- Se `crit` estiver presente, deve ser uma lista não vazia de parâmetros críticos compreendidos. A biblioteca atualmente não implementa extensões críticas; por isso rejeita `crit: []`, `crit: ["b64"]` e declarações semelhantes, mesmo quando o parâmetro está presente no header.
- A resolução de chaves usa somente o segredo/caminhos locais configurados e o `kid` validado. `jwk`, `jku`, `x5u` e `x5c` não são buscados, processados nem confiados.
- Header, payload e assinatura aceitam apenas Base64URL sem padding (`A-Z`, `a-z`, `0-9`, `-`, `_`). Espaços, `+`, `/`, `=` e bits finais não canônicos são rejeitados.

`decodeToken()` apenas decodifica o payload. Ele não autentica o token; sempre chame `validateToken()` antes.

### Validação opcional de `sub`

Defina `$jwt->expectedSubject` quando a aplicação exigir um `sub` específico. A comparação é estrita e sensível a maiúsculas, sem `trim`, conversão de tipo, normalização ou interpretação como expressão regular. Quando o valor permanece `null`, tokens sem `sub` continuam compatíveis.

## Rotação de chaves HMAC (`kid`)

Registre múltiplos segredos e assine novos tokens com a chave atual.

 ```php
 $jwt = new JwToken('segredo-atual', 'HS256');
 $jwt->setHmacKeys([
     'v1' => random_bytes(32),
     'v2' => random_bytes(32),
 ]);

 $token = $jwt->createToken($payload, 120, ['kid' => 'v2']);
 $jwt->validateToken($token);
 ```

Se o header não trouxer `kid`, a chave padrão configurada é usada. `kid` desconhecido ou malformado é rejeitado e nunca faz fallback para outra chave.

## Uso com RSA (RS256, RS384, RS512)

Configure os caminhos das chaves privada e pública e deixe o OpenSSL cuidar da assinatura. JwToken suporta três algoritmos de assinatura RSA:

- **RS256** - RSA com SHA-256 (mais comum)
- **RS384** - RSA com SHA-384 (segurança aumentada)
- **RS512** - RSA com SHA-512 (máxima segurança)

Todas as variantes RS* rejeitam tipos que não sejam RSA e módulos RSA menores que 2048 bits durante a assinatura e a validação.

 ```php
 // Usando RS256
 $jwt = new JwToken(
     secretKey: 'não usado para RSA',
     algorithm: 'RS256',
     pathPrivateKey: __DIR__ . '/keys/private.pem',
     pathPublicKey: __DIR__ . '/keys/public.pem'
 );

 // Ou usando RS384 para maior segurança
 $jwt = new JwToken(
     secretKey: 'não usado para RSA',
     algorithm: 'RS384',
     pathPrivateKey: __DIR__ . '/keys/private.pem',
     pathPublicKey: __DIR__ . '/keys/public.pem'
 );

 // Ou usando RS512 para máxima segurança
 $jwt = new JwToken(
     secretKey: 'não usado para RSA',
     algorithm: 'RS512',
     pathPrivateKey: __DIR__ . '/keys/private.pem',
     pathPublicKey: __DIR__ . '/keys/public.pem'
 );

 $token = $jwt->createToken($payload);
 if ($jwt->validateToken($token)) {
     $claims = $jwt->decodeToken($token);
 }
 ```

Armazene chaves RSA de ao menos 2048 bits fora do diretório público (ex.: `storage/keys` ou volume seguro).

## Uso com ES256

ES256 usa a extensão nativa OpenSSL com ECDSA na curva NIST P-256 (`prime256v1`) e SHA-256. As chaves privada e pública devem estar em PEM e usar exatamente essa curva; chaves RSA, Ed25519, secp256k1, P-384 e P-521 são rejeitadas.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'prime256v1',
]);
if ($keyPair === false) {
    throw new RuntimeException('Não foi possível gerar o par P-256.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Não foi possível exportar a chave pública P-256.');
}

file_put_contents(__DIR__ . '/keys/es256.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es256.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'não usado para ES256',
    algorithm: 'ES256',
    pathPrivateKey: __DIR__ . '/keys/es256.private.pem',
    pathPublicKey: __DIR__ . '/keys/es256.public.pem'
);

$token = $jwt->createToken(['sub' => 'usuario-123']);
$valido = $jwt->validateToken($token);
```

Para rotação, registre pares PEM correspondentes com `setEcKeyPaths()` e selecione um `kid` validado. A implementação não impõe normalização low-S: preserva a interoperabilidade JOSE aceitando assinaturas ECDSA válidas sem uma política adicional não normativa.

## Uso com ES256K

ES256K é o identificador definido pela RFC 8812 §3.2 para ECDSA usando `secp256k1` e SHA-256. Ele é distinto de ES256, que usa P-256 (`prime256v1`); as chaves das duas curvas não são intercambiáveis. O projeto verifica a identidade exata da curva, além do tamanho, e rejeita chaves P-256, P-384, P-521, RSA e Ed25519.

O backend OpenSSL ativo precisa conseguir gerar e usar `secp256k1`. Isso depende dos provedores carregados e das políticas criptográficas do ambiente. Ao selecionar ES256K, a biblioteca faz uma verificação nativa de capacidade; se a curva estiver indisponível, lança `InvalidArgumentException` explícita. Não há fallback para ES256.

As chaves devem ser arquivos PEM EC em `secp256k1`. O OpenSSL usa DER internamente; a biblioteca converte para o formato JOSE canônico `R || S`, com 32 bytes por componente, validando `1 <= R,S < n` contra a ordem correta de secp256k1. A assinatura tem 64 bytes e o segmento Base64URL sem padding tem 86 caracteres.

```php
$keyPair = @openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp256k1',
]);
if ($keyPair === false) {
    throw new RuntimeException('O backend OpenSSL ativo não consegue gerar chaves secp256k1.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Não foi possível exportar a chave pública secp256k1.');
}

file_put_contents(__DIR__ . '/keys/es256k.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es256k.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'não usado para ES256K',
    algorithm: 'ES256K',
    pathPrivateKey: __DIR__ . '/keys/es256k.private.pem',
    pathPublicKey: __DIR__ . '/keys/es256k.public.pem',
);

$token = $jwt->createToken(['sub' => 'usuario-123']);
$valido = $jwt->validateToken($token);
```

Para rotação, use a mesma API ECDSA pública:

```php
$jwt->setEcKeyPaths(
    ['atual' => __DIR__ . '/keys/es256k.private.pem'],
    ['atual' => __DIR__ . '/keys/es256k.public.pem'],
);
$token = $jwt->createToken(['sub' => 'usuario-123'], 120, ['kid' => 'atual']);
$valido = $jwt->validateToken($token);
```

A verificação aceita assinaturas válidas com `1 <= R,S < n`; low-S não é obrigatório e S não é normalizado silenciosamente. A implementação cobre apenas assinatura e verificação JOSE. Não oferece recovery ID, recuperação de chave pública, formato de transação blockchain ou hash Keccak. Consulte RFC 8812 §3.2 para ES256K, SEC 2 §2.4.1 para os parâmetros e a ordem de secp256k1, e RFC 7518 §3.4 para a representação JOSE ECDSA.

## Uso com EdDSA legado

A [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html) deprecia o identificador polimórfico `EdDSA` e recomenda identificadores que especificam completamente o algoritmo. Para novas aplicações, prefira `Ed25519` ou `Ed448`. A [RFC 8037](https://www.rfc-editor.org/rfc/rfc8037.html) define EdDSA com chaves Ed25519 e Ed448. Por compatibilidade, o JwToken aceita `EdDSA` apenas quando a aplicação seleciona explicitamente a curva confiável no construtor; o header continua exigindo exatamente `EdDSA`, sem seleção pelo token ou tamanho da assinatura.

```php
$jwt = new JwToken(
    secretKey: 'não usado',
    algorithm: 'EdDSA',
    pathPrivateKey: $privateKeyPath,
    pathPublicKey: $publicKeyPath,
    edDsaCurve: 'Ed25519', // ou 'Ed448'
);
```

O backend, formato/validação das chaves e mapa de rotação `kid` são os mesmos da curva selecionada. Não há alias, fallback nem tentativa do outro algoritmo. A RFC 8037 especifica EdDSA para chaves Ed25519 e Ed448.

## Uso com Ed448

`Ed448` é o identificador JOSE plenamente especificado pela RFC 9864 para o conjunto Ed448 da RFC 8032. É distinto do identificador polimórfico legado `EdDSA`, de Ed25519, X448 e Ed448ph. JwToken passa os bytes originais do signing input JWS a `openssl_sign()` e `openssl_verify()` com digest `0`: Ed448 puro, contexto vazio e SHAKE256 interno. Não há pré-hash, contexto personalizado, conversão DER ou fallback Sodium.

O suporte requer PHP 8.4+, `ext-openssl`, OpenSSL 3+ e um provider ativo que gere, assine e verifique Ed448. A biblioteca testa essas operações ao selecionar o algoritmo e lança `InvalidArgumentException` explícita se indisponível; os outros algoritmos continuam funcionais. Use arquivos PEM de chave privada (normalmente PKCS#8) e pública (SubjectPublicKeyInfo), interpretados pelo OpenSSL. A biblioteca exige o tipo exato Ed448 e rejeita Ed25519, X448, X25519, RSA, DSA e EC.

A seed privada RFC 8032 e a chave pública têm 57 bytes brutos. A assinatura do OpenSSL é usada diretamente: 114 bytes e segmento Base64URL canônico sem padding com 152 caracteres.

```php
$keyPair = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_ED448]);
if ($keyPair === false) {
    throw new RuntimeException('O provider OpenSSL ativo não consegue gerar chaves Ed448.');
}

if (!openssl_pkey_export($keyPair, $privatePem)) {
    throw new RuntimeException('Não foi possível exportar a chave privada Ed448.');
}
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Não foi possível exportar a chave pública Ed448.');
}

file_put_contents(__DIR__ . '/keys/ed448.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/ed448.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'não usado para Ed448',
    algorithm: 'Ed448',
    pathPrivateKey: __DIR__ . '/keys/ed448.private.pem',
    pathPublicKey: __DIR__ . '/keys/ed448.public.pem',
);
$token = $jwt->createToken(['sub' => 'usuario-123']);
$valido = $jwt->validateToken($token);
```

A rotação usa `setEd448KeyPaths()` e um `kid` configurado:

```php
$jwt->setEd448KeyPaths(
    ['atual' => __DIR__ . '/keys/ed448.private.pem'],
    ['atual' => __DIR__ . '/keys/ed448.public.pem'],
);
$token = $jwt->createToken(['sub' => 'usuario-123'], 120, ['kid' => 'atual']);
$valido = $jwt->validateToken($token);
```

As assinaturas Ed448 são determinísticas para o mesmo signing input e chave, e Ed448 não é pós-quântico. A suíte compara os vetores oficiais da RFC 8032 §7.4 para mensagem vazia e não vazia.

## Uso com ES384

ES384 usa ECDSA na curva NIST P-384 (`secp384r1`) com SHA-384. As chaves devem ser PEM de EC e usar exatamente essa curva. A assinatura JOSE possui exatamente 96 bytes: `R` sem sinal com 48 bytes seguido de `S` com 48 bytes; a conversão DER é estrita e valida os componentes contra a ordem do grupo P-384.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp384r1',
]);
if ($keyPair === false) {
    throw new RuntimeException('Não foi possível gerar o par P-384.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Não foi possível exportar a chave pública P-384.');
}

file_put_contents(__DIR__ . '/keys/es384.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es384.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'não usado para ES384',
    algorithm: 'ES384',
    pathPrivateKey: __DIR__ . '/keys/es384.private.pem',
    pathPublicKey: __DIR__ . '/keys/es384.public.pem'
);

$token = $jwt->createToken(['sub' => 'usuario-123']);
$valido = $jwt->validateToken($token);
```

Use `setEcKeyPaths()` para rotação das chaves ES384. ES384 aceita apenas `secp384r1`; use ES256K explicitamente para `secp256k1`.

## Uso com ES512

ES512 usa ECDSA na curva NIST P-521 (`secp521r1`) com SHA-512. As chaves devem ser PEM de EC e usar exatamente essa curva. A assinatura JOSE possui exatamente 132 bytes: `R` sem sinal com 66 bytes seguido de `S` com 66 bytes. Como P-521 possui 521 bits, os sete bits mais significativos de cada componente devem ser zero; a ordem do grupo também é validada.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_EC,
    'curve_name' => 'secp521r1',
]);
if ($keyPair === false) {
    throw new RuntimeException('Não foi possível gerar o par P-521.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Não foi possível exportar a chave pública P-521.');
}

file_put_contents(__DIR__ . '/keys/es512.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/es512.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'não usado para ES512',
    algorithm: 'ES512',
    pathPrivateKey: __DIR__ . '/keys/es512.private.pem',
    pathPublicKey: __DIR__ . '/keys/es512.public.pem'
);

$token = $jwt->createToken(['sub' => 'usuario-123']);
$valido = $jwt->validateToken($token);
```

Use `setEcKeyPaths()` para rotação das chaves ES512. ES512 aceita apenas `secp521r1`; use ES256K explicitamente para `secp256k1`. O vetor ES512 do Apêndice A.4 da RFC 7515 é coberto pela suíte de testes.

## Uso com PS256

PS256 é diferente de RS256: usa RSASSA-PSS, SHA-256 para o hash da mensagem, MGF1 com SHA-256 e salt exatamente de 32 bytes. Aceita chaves RSA em PEM com módulo de pelo menos 2048 bits. O tamanho automático do salt não é utilizado e não há fallback para PKCS#1 v1.5.

```php
$keyPair = openssl_pkey_new([
    'private_key_type' => OPENSSL_KEYTYPE_RSA,
    'private_key_bits' => 2048,
]);
if ($keyPair === false) {
    throw new RuntimeException('Não foi possível gerar o par RSA.');
}

openssl_pkey_export($keyPair, $privatePem);
$details = openssl_pkey_get_details($keyPair);
$publicPem = $details['key'] ?? null;
if (!is_string($publicPem)) {
    throw new RuntimeException('Não foi possível exportar a chave pública RSA.');
}

file_put_contents(__DIR__ . '/keys/ps256.private.pem', $privatePem);
file_put_contents(__DIR__ . '/keys/ps256.public.pem', $publicPem);

$jwt = new JwToken(
    secretKey: 'não usado para PS256',
    algorithm: 'PS256',
    pathPrivateKey: __DIR__ . '/keys/ps256.private.pem',
    pathPublicKey: __DIR__ . '/keys/ps256.public.pem'
);

$token = $jwt->createToken(['sub' => 'usuario-123']);
$valido = $jwt->validateToken($token);
```

PS256, PS384 e PS512 usam a mesma API de rotação `setRsaKeyPaths()` do RS256. Cada variante fixa seu próprio hash, MGF1 e salt de 32, 48 e 64 bytes. `kid` desconhecido ou malformado é rejeitado e não pode selecionar uma chave de fallback. PS512 não oferece 512 bits de segurança; o nome identifica o uso de SHA-512 na família JOSE.

### Workflow de rotação RSA

1. Gere um novo par de chaves e registre-o em `setRsaKeyPaths`.
2. Comece a assinar com o novo `kid` enquanto o par antigo continua registrado.
3. Monitore o tráfego para saber quando poucos tokens antigos circulam.
4. Remova o `kid` legado e atualize o `pathPublicKey` padrão quando for seguro.

 ```php
 $jwt->setRsaKeyPaths(
     ['k1' => __DIR__ . '/keys/private_v1.pem', 'k2' => __DIR__ . '/keys/private_v2.pem'],
     ['k1' => __DIR__ . '/keys/public_v1.pem', 'k2' => __DIR__ . '/keys/public_v2.pem']
 );

 $jwt->createToken($payload, 300, ['kid' => 'k2']);
 $jwt->validateToken($token);
 ```

## Revogação e `jti`

Toda geração garante `jti` e, se um revocation store estiver configurado, ela é consultada em cada validação.

 ```php
 class InMemoryRevocationStore implements RevocationStoreInterface
 {
     public function __construct(private array $revocados) {}

     public function isRevoked(string $jti): bool
     {
         return in_array($jti, $this->revocados, true);
     }
 }

 $jwt = new JwToken($secret);
 $jwt->revocationStore = new InMemoryRevocationStore(['jti-comprometido']);
 ```

Substitua `InMemory` por Redis ou banco de dados em produção. Revogue tokens assim que detectar vazamentos.

A revogação usa somente o `jti` recebido pelo `RevocationStoreInterface`; como a interface não recebe `iss`, aplicações com múltiplos emissores devem namespacear os `jti`. Revogação não é prevenção de replay. Para exigir `jti` válido de 16 a 128 caracteres quando houver store, use `$jwt->setRequireJtiForRevocation(true)`. Exceções do backend fazem a validação falhar de forma fechada com erro genérico.

## Auditoria de segurança e escopo de conformidade

Foi realizada uma auditoria defensiva global do código-fonte de `src/JwToken.php` em **04/12/2026**, cobrindo a RFC 7515 §4.1.11, a canonicalidade de Base64URL, os tamanhos mínimos de chaves HMAC, a validação dos módulos RSA de RS*, ECDSA P-521 e o isolamento dos parâmetros RSA-PSS PS256/PS384/PS512.

A auditoria verificou:

- rejeição de declarações `crit` não suportadas ou não compreendidas;
- isolamento contra parâmetros de chave embutidos ou remotos (`jwk`, `jku`, `x5u`, `x5c`);
- validação canônica e sem padding dos segmentos Base64URL;
- rejeição de `alg=none`, confusão entre famílias HMAC/RSA e algoritmos divergentes;
- comparação HMAC em tempo constante e tratamento estrito do resultado RSA;
- testes de regressão para headers críticos, encoding não canônico e espaços externos.

Esta é uma auditoria de código no repositório, não uma certificação externa nem uma garantia de segurança para aplicações integradoras. A aplicação ainda deve proteger segredos, configurar `issuer`/`audience`, aplicar autorização e manter dependências atualizadas.

## Boas práticas de segurança

- Armazene segredos e chaves RSA em vaults; nunca no repositório.
- Use tokens curtos (5–15 minutos) e um fluxo de refresh tokens seguro.
- Defina `expectedIssuer` e `expectedAudience` em todas as validações.
- Prefira `HS512` ou `RS256`; use algoritmos menores apenas por compatibilidade.
- Monitore falhas em `validateToken()` para identificar fraudes ou drift de relógio.
- Logue decisões de revogação baseadas em `jti`.
- Consulte a [política de segurança](SECURITY.md) para saber como reportar vulnerabilidades e quais branches ainda recebem correções.

### Proteções de segurança integradas

Esta biblioteca implementa múltiplas camadas de defesa contra ataques comuns a JWT:

| Proteção | Implementação | Previne |
| --- | --- | --- |
| **Whitelist de algoritmos** | Apenas `HS256/384/512` e `RS256` permitidos | Ataques `alg=none` |
| **Validação estrita de algoritmo** | `alg` do header deve coincidir com configuração | Ataques de confusão de chaves (HMAC/RSA) |
| **Comparação em tempo constante** | `hash_equals()` para assinaturas HMAC | Ataques de timing |
| **Limite de tamanho** | Máximo de 8.192 bytes | Negação de serviço |
| **Proteção de clock skew** | Configurável via `setClockSkew()` (máx 60s) | Replay attacks com manipulação de relógio |
| **Validação de idade** | Tokens com `iat` > 1 ano são rejeitados | Abuso de tokens antigos |
| **Claims obrigatórios** | `iss`/`aud` exigidos quando configurados | Bypass por validação insuficiente |
| **Base64url estrito** | Padding e validação adequados | Manipulação de encoding |

#### Configurando clock skew com segurança

```php
// Padrão é 10 segundos, máximo permitido é 60 segundos
$jwt->setClockSkew(30); // Recomendado para produção
```

#### Limites de idade do token

```php
// Rejeitar tokens com 'iat' mais antigo que o especificado (padrão: 1 ano)
$jwt->setMaxTokenAge(86400 * 30); // 30 dias no máximo
```
 ```bash
 expose_php=0
 display_errors=0
 log_errors=1
 session.cookie_secure=1
 session.cookie_httponly=1
 open_basedir=/app:/tmp
 ```

## Desenvolvimento e verificação

O projeto requer PHP 8.4+ e disponibiliza scripts Composer para a verificação completa:

```bash
composer install
composer test              # PHPUnit sem cobertura
composer test-coverage     # PHPUnit com cobertura HTML/texto
composer quality:stan      # PHPStan
composer quality:cs       # Verificação do PHP CS Fixer
composer quality:fix      # Aplicação do PHP CS Fixer
composer quality:mutation # Testes de mutação com Infection
composer quality           # Análise estática e padrões de código
```

Os workflows do GitHub Actions executam instalação de dependências, análise estática, testes, cobertura e revisão de dependências em pull requests e pushes nas branches principais.
 
# JwToken

Biblioteca em PHP para criação, assinatura e validação de JSON Web Tokens (JWT), com suporte a:

- HMAC (HS256, HS384, HS512)
- RSA (RS256, RS384, RS512)
 - RSA-PSS PS256/PS384/PS512 (SHA/MGF1 explícitos e salt de 32/48/64 bytes)
 - ECDSA ES256/ES256K/ES384/ES512 (P-256/secp256k1/P-384/P-521 com SHA-256/SHA-256/SHA-384/SHA-512)
 - Ed448 puro via OpenSSL 3; Ed25519 permanece no Sodium
 - EdDSA legado com curva Ed25519/Ed448 escolhida pela aplicação; prefira identificadores plenamente especificados conforme RFC 9864
- Claims de tempo (`exp`, `nbf`, `iat`) e de contexto (`iss`, `aud`)
- `jti` (ID único de token) e integração opcional com revogação

> **Importante:** esta biblioteca é pensada para uso em produção. Leia a seção de “Boas práticas de segurança” antes de integrar.

## Instalação

Via Composer:

```bash
composer require omegaalfa/jwtoken
```

`ext-sodium` é opcional e necessária para `Ed25519` e para `EdDSA` configurado com Ed25519. Ed448 usa `ext-openssl`, exige PHP 8.4+, OpenSSL 3+ e suporte no provider ativo; EdDSA é legado/depreciado e requer curva Ed25519 ou Ed448 definida pela aplicação; se indisponível, falha explicitamente sem fallback. As chaves PEM são interpretadas e validadas pelo OpenSSL. ES256K também depende do provider ativo. PS256, PS384 e PS512 exigem PHP 8.6+ com a API OpenSSL de seis parâmetros para RSA-PSS.

## Conceitos e recursos

- **Algoritmos HMAC (HS256/384/512)** via `hash_hmac`, com mapeamento interno para `sha256`, `sha384`, `sha512`.
- **RSA (RS256/384/512)** via `openssl_sign` / `openssl_verify`, usando arquivos PEM de chave privada/pública.
- **PS256** via OpenSSL RSA-PSS nativo, com SHA-256, MGF1-SHA-256 e salt de 32 bytes.
- **PS384** via OpenSSL RSA-PSS nativo, com SHA-384, MGF1-SHA-384 e salt de 48 bytes.
- **PS512** via OpenSSL RSA-PSS nativo, com SHA-512, MGF1-SHA-512 e salt de 64 bytes.
- **ES256** via `openssl_sign` / `openssl_verify`, com conversão rigorosa DER↔JOSE e validação da curva P-256.
- **ES256K** via `openssl_sign` / `openssl_verify`, com `secp256k1`, SHA-256, conversão rigorosa DER↔JOSE e validação da ordem do grupo.
- **ES256K** via OpenSSL nativo, ECDSA em `secp256k1` com SHA-256, conversão rigorosa DER↔JOSE e assinatura JOSE `R || S` de 64 bytes; requer suporte da curva no backend ativo.
- **ES384** via `openssl_sign` / `openssl_verify`, com conversão rigorosa DER↔JOSE, validação da curva P-384 e assinaturas JOSE de 96 bytes.
- **ES512** via `openssl_sign` / `openssl_verify`, com conversão rigorosa DER↔JOSE, validação da curva P-521 e assinaturas JOSE de 132 bytes.
- **Ed25519** via `sodium_crypto_sign_detached` / `sodium_crypto_sign_verify_detached`, usando arquivos binários brutos de 64 bytes (privada) e 32 bytes (pública).
- **Ed448** via `openssl_sign` / `openssl_verify` com algoritmo `0`, Ed448 puro, contexto vazio e assinatura JOSE de 114 bytes.
- **EdDSA legado** exige curva Ed25519 ou Ed448 explicitamente configurada; a biblioteca não a infere do token e recomenda os identificadores plenamente especificados para novas aplicações.
- **Requisito**: Ed448 requer PHP 8.4+ e OpenSSL 3 com suporte Ed448 no provider ativo; PS256, PS384 e PS512 requerem PHP 8.6+ com API OpenSSL de seis parâmetros para RSA-PSS.
- **Claims suportadas:**
  - `exp` (expiração) – validada automaticamente.
  - `nbf` (not before) – rejeita tokens usados antes do tempo.
  - `iat` (issued at) – pode ser usada com tolerância de clock.
  - `iss` (issuer) – comparada com `expectedIssuer`.
  - `aud` (audience) – comparada com `expectedAudience`.
  - `jti` (JWT ID) – gerada automaticamente se ausente e usada com `RevocationStoreInterface`.
- **Proteções adicionais:**
  - Limite máximo de tamanho de token.
  - Parsing seguro (3 segmentos, Base64/JSON estrito).
  - Comparação de assinatura HMAC com `hash_equals` (proteção contra timing attacks).

## Uso básico com HMAC (HS256)

```php
use Omegaalfa\Jwtoken\JwToken;

$secret = getenv('JWT_SECRET');
if ($secret === false) {
    throw new RuntimeException('JWT_SECRET não configurado');
}

$jwt = new JwToken($secret, 'HS256');

// Opcional: política de validação
$jwt->expectedIssuer = 'https://seu-issuer.com';
$jwt->expectedAudience = 'sua-api';

$payload = [
    'sub' => 'user-123',
    'name' => 'John Doe',
    'email' => 'john.doe@example.com',
    'iss' => 'https://seu-issuer.com',
    'aud' => 'sua-api',
    'iat' => time(),
    'exp' => time() + 3600,
];

$token = $jwt->createToken($payload);

// Validação
if ($jwt->validateToken($token)) {
    $decoded = $jwt->decodeToken($token);
    print_r($decoded);
}
```

## Rotação de chaves HMAC com `setHmacKeys` e `kid`

Para facilitar rotação de segredos HMAC, você pode registrar múltiplas chaves e usar o header `kid`:

```php
use Omegaalfa\Jwtoken\JwToken;

$fallbackSecret = getenv('JWT_SECRET'); // chave padrão

$jwt = new JwToken($fallbackSecret, 'HS256');

// Registra múltiplos segredos identificados por kid
$jwt->setHmacKeys([
    'v1' => random_bytes(32),
    'v2' => random_bytes(32),
]);

// Ao criar tokens novos, use sempre o kid da chave atual
$payload = [
    'sub' => 'user-123',
    'iss' => 'https://seu-issuer.com',
    'aud' => 'sua-api',
];

$token = $jwt->createToken($payload, 60, ['kid' => 'v2']);

// Na validação, o header é decodificado, o kid é lido e a chave correta é usada automaticamente
$jwt->validateToken($token); // true se assinatura estiver consistente
```

Se o header não tiver `kid`, a biblioteca usa o `secretKey` passado no construtor. Se o `kid` estiver presente, mas não estiver registrado, a validação será rejeitada sem fallback.

## Uso com RS256 (chave pública/privada)

```php
use Omegaalfa\Jwtoken\JwToken;

$jwt = new JwToken(
    secretKey: 'não usado para RS256',
    algorithm: 'RS256',
    pathPrivateKey: __DIR__ . '/keys/private.pem',
    pathPublicKey: __DIR__ . '/keys/public.pem',
);

$payload = [
    'sub' => 'user-123',
    'iss' => 'https://seu-issuer.com',
    'aud' => 'sua-api',
];

$token = $jwt->createToken($payload);

if ($jwt->validateToken($token)) {
    $decoded = $jwt->decodeToken($token);
}
```

Garanta que suas chaves RSA tenham pelo menos 2048 bits e sejam armazenadas fora da árvore pública do projeto (ex.: `storage/keys` ou variáveis de ambiente/pasta segura montada no container).

### Rotação de chaves RSA com `setRsaKeyPaths` e `kid`

Da mesma forma que em HMAC, você pode registrar múltiplos pares de chaves RSA e selecionar qual usar por `kid`:

```php
use Omegaalfa\Jwtoken\JwToken;

$jwt = new JwToken(
    secretKey: 'não usado para RS256',
    algorithm: 'RS256',
    pathPrivateKey: __DIR__ . '/keys/private_default.pem',
    pathPublicKey: __DIR__ . '/keys/public_default.pem',
);

// Registra caminhos específicos para cada kid
$jwt->setRsaKeyPaths(
    [
        'k1' => __DIR__ . '/keys/private_v1.pem',
        'k2' => __DIR__ . '/keys/private_v2.pem',
    ],
    [
        'k1' => __DIR__ . '/keys/public_v1.pem',
        'k2' => __DIR__ . '/keys/public_v2.pem',
    ],
);

$payload = [
    'sub' => 'user-123',
    'iss' => 'https://seu-issuer.com',
    'aud' => 'sua-api',
];

// Gera token assinado com o par de chaves v2
$token = $jwt->createToken($payload, 60, ['kid' => 'k2']);

// Na validação, o header é lido, o kid é resolvido e a chave pública correta é usada
$jwt->validateToken($token); // true se o par de chaves e o kid estiverem consistentes
```

Se o header não tiver `kid`, a biblioteca usa os caminhos padrão `pathPrivateKey`/`pathPublicKey`. Se o `kid` estiver presente, mas não estiver registrado, a validação será rejeitada sem fallback.

#### Estratégia prática de rotação RSA

Uma estratégia comum de rotação de chaves é:

1. **Introduzir nova chave**: gerar um novo par de chaves (`k2`) e configurá‑lo em `setRsaKeyPaths`, mantendo a chave antiga (`k1`) para validação.
2. **Passar a assinar com `k2`**: em todos os lugares que emitem tokens, usar `['kid' => 'k2']` em `createToken()`. Tokens antigos ainda serão válidos porque `k1` continua cadastrado.
3. **Monitorar uso de `k1`**: acompanhar logs/telemetria para ver quando o volume de tokens antigos cai a um nível aceitável.
4. **Desligar `k1`**: remover as entradas de `k1` em `setRsaKeyPaths` (e/ou alterar `pathPublicKey` padrão), de forma que tokens assinados com a chave antiga deixem de ser aceitos.

Esse fluxo permite rotação gradual sem derrubar usuários, mantendo validação estrita de `alg` e `kid`.

## Revogação e `jti`

Todos os tokens gerados passam a ter um `jti` (ID único) quando o payload não fornece um:

- Se você configurar `revocationStore` com uma implementação de `RevocationStoreInterface`, pode bloquear tokens específicos.

Exemplo simples em memória (apenas para testes):

```php
use Omegaalfa\Jwtoken\RevocationStoreInterface;
use Omegaalfa\Jwtoken\JwToken;

class InMemoryRevocationStore implements RevocationStoreInterface
{
    public function __construct(private array $revoked = []) {}

    public function isRevoked(string $jti): bool
    {
        return in_array($jti, $this->revoked, true);
    }
}

$jwt = new JwToken('secret_key');
$jwt->revocationStore = new InMemoryRevocationStore(['jti-comprometido']);
```

## Boas práticas de segurança

- Sempre use segredos fortes, armazenados em variáveis de ambiente ou secret manager (nunca em código-fonte).
- Prefira `HS512` ou `RS256` salvo exigência de compatibilidade.
- Defina `expectedIssuer` e `expectedAudience` para evitar uso de tokens fora do contexto esperado.
- Use tempos de expiração curtos para tokens de acesso (ex.: 5–15 min) e, se necessário, implemente refresh tokens separados.
- Habilite e configure revogação (`jti` + store) para permitir logout e bloqueio de tokens comprometidos.

## Configuração recomendada de ambiente (`php.ini`)

```bash
expose_php=0
display_errors=0
log_errors=1
session.cookie_secure=1
session.cookie_httponly=1
open_basedir=/app:/tmp
```
