# WP Guardian Security Review — 0.3.0-beta.1

**Review type:** Internal engineering self-review  
**Review date:** 2026-12-13  
**Reviewer independence:** Not independent; prepared by the project implementation assistant  
**External penetration test:** Not performed  
**Release status:** Pre-release development milestone only

## Scope reviewed

The review covers the current source implementation of the request firewall, authentication challenges, malware heuristics, file quarantine/restore, integrity monitoring, WPScan adapter, remediation controls and the disposable WordPress integration workflow.

## Implemented controls observed

- Capability checks and action-specific WordPress nonces protect administrator actions.
- Firewall defaults to monitor mode; exact IP allow/deny lists and trusted-proxy parsing are opt-in/configured.
- Request inspection is bounded and does not store raw request bodies in the event log.
- Login throttling uses transient counters; MFA uses TOTP, encrypted user-meta secrets and one-time hashed recovery codes.
- Turnstile verification is performed server-side before standard wp-login password authentication when configured.
- Malware scanning uses bounded file/database heuristics and does not automatically delete or rewrite content.
- File quarantine requires a configured writable directory proven outside both WordPress and the web document root; file hashes are checked before moving and restoring.
- Vulnerability advisories are classified as affected/not affected only when supported by explicit version bounds; unsupported ranges remain unknown.
- Remediation preserves unrelated firewall settings and supports restoring the previous settings snapshot.
- CI provisions a disposable WordPress + MariaDB instance and exercises selected integration paths.

## Material limitations and residual risks

1. **No managed commercial WAF feed.** The bundled ruleset is local and heuristic. It does not provide vendor-managed signatures, IP reputation, virtual patching, bot intelligence, or an edge firewall. Request-body inspection is bounded and does not cover every protocol or application path.
2. **Malware scanning is heuristic, not a complete malware engine.** It can produce false positives and miss obfuscated, novel, encrypted, oversized or unsupported payloads. Database findings are indicators only and cannot be quarantined by the file quarantine workflow. The baseline does not prove a site is clean. The scanner excludes its own plugin directory to avoid matching signature definitions and inspects bounded post/option samples rather than the entire database.
3. **Quarantine has operational prerequisites.** It is disabled until an external non-web-root directory is configured. The current workflow validates move/restore in a disposable local environment; production filesystem, SELinux, container and cross-device behavior require staging validation.
4. **Vulnerability intelligence depends on WPScan.** Coverage, quotas, API availability and advisory schema can change. Complex or unsupported version ranges remain unknown; this is not a comprehensive vulnerability database.
5. **MFA scope is limited.** TOTP and recovery codes protect the standard WordPress login form only. Application passwords, XML-RPC, REST/custom authentication and external identity providers are outside this module. TOTP encryption derives from the WordPress authentication salt; rotating salts can make stored MFA secrets undecryptable, and login enforcement fails closed.
6. **Turnstile is optional and provider-dependent.** It requires site/secret keys and network access to Cloudflare. If configured and the verification service is unavailable, standard password login fails closed.
7. **Integrity baselines are local.** An attacker with sufficient database/filesystem control may tamper with a local baseline. Off-host signed baselines and immutable storage are not implemented. Uploads are excluded from the SHA-256 integrity baseline even though executable uploads are included in malware heuristics.
8. **Remediation is narrow.** It changes selected WordPress runtime options only. It does not safely rewrite server configuration, filesystem permissions, wp-config.php, database privileges or web-server rules.
9. **Test coverage is not production certification.** CI currently exercises one disposable WordPress/PHP/MariaDB configuration. Browser-based login flows, supported-version matrix, multisite, load/performance, concurrency, backup-failure and adversarial WAF false-positive suites remain incomplete.
10. **Independent assurance is outstanding.** No external source-code audit, penetration test, signed auditor report or remediation verification has been supplied.

## Required release gates

- Commission an independent WordPress security specialist to audit source code and perform scoped penetration testing.
- Add a maintained signed WAF rules feed or a documented integration with an established WAF provider.
- Expand malware detection with maintained signatures, robust false-positive review, safe database remediation and signed/off-host baselines.
- Expand authentication coverage and test recovery, session revocation and alternative authentication paths.
- Validate quarantine and remediation on representative production-like hosting environments.
- Run a supported WordPress/PHP matrix, multisite tests, performance tests and browser-based end-to-end authentication tests.
- Resolve or formally accept findings from the external auditor and publish the assessment scope/date/summary.

## Conclusion

The current branch adds meaningful security controls and repeatable smoke tests, but it does **not** establish feature parity with Wordfence or Solid Security and must not be marketed as a production-equivalent replacement. This document is an internal self-review, not an independent audit or penetration-test report.
