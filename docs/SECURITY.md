# Security Policy

This project prioritizes rapid remediation of vulnerabilities related to JWT tokens, cryptographic keys, and authentication flows. Below are the support details and recommended process for reporting security issues.

## Supported Versions

Security updates are actively maintained for:

| Version | Active Support |
| --- | --- |
| `main` (main branch) | ✅ |
| `1.x` (releases compatible with PHP 8.4+) | ✅ |
| previous versions | ❌ (no updates) |

If you're using an older release, consider upgrading to benefit from security fixes and cryptographic improvements.

## Reporting a Vulnerability

1. Create a private security issue on GitHub using the security advisory template if available.
2. Alternatively, send an email to security@omegaalfa.dev with:
   - Complete description of the scenario and impact (forged token, invalid signature, etc.).
   - Minimal steps to reproduce, including `php`/`openssl` commands when applicable.
   - PHP version (8.4+) and the `JwToken` branch or tag in use.
3. If possible, include a PoC (e.g., PHP script + token) to expedite triage.

## What to Expect

- 📩 We confirm receipt within 24 business hours.
- 🛡️ We request additional information as needed and keep you updated every 2–3 days during investigation.
- 📦 We publish fixes as quickly as possible and notify via the issue or email used for initial contact.
- If there's no feedback within 7 days, we'll review priority and communicate current status.

## Best Practices for Reporters

- Do not share details publicly until a fix or official advisory is available.
- Include urgency level or severity classification (e.g., high if unlimited tokens can be forged).
- Indicate whether the vulnerability affects HMAC and RS256 integrations, especially key rotation routines.

Thank you for helping keep JwToken secure. Together we protect critical authentication flows.

## Recent defensive audit

On 2026-12-02, `../src/JwToken.php` was reviewed against the JWS/JWT parsing requirements relevant to RFC 7515:

- unsupported or unrecognized `crit` declarations are rejected;
- `jwk`, `jku`, `x5u` and `x5c` do not influence key resolution;
- header, payload and signature segments require canonical, unpadded Base64URL;
- surrounding whitespace, invalid alphabet characters and non-canonical trailing bits are rejected.

Regression tests cover these cases in `../tests/JwtManagerTest.php`. This was a focused repository code audit, not an independent certification or a full application penetration test.

## Verification commands

Before submitting a security-sensitive change, run:

```bash
composer test
composer test-coverage
composer quality
composer quality:mutation
```

The GitHub Actions workflows also run unit tests, static analysis, coverage and dependency review.
