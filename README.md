# SoroushTechCraft WP Guardian

**WordPress Security Monitoring & Hardening Suite**  
*Secure your WordPress. Stay in control.*

WP Guardian combines transparent security checks, request inspection, login throttling, file integrity baselines, optional vulnerability intelligence and explicitly approved runtime hardening.

## Current development version: 0.3.0-beta.1

### Implemented modules
- Core, plugin, theme and WordPress configuration health checks.
- Layered request firewall with monitor/block modes, bounded GET/POST payload inspection, exact IP allow/deny lists, trusted proxy parsing and optional per-path rate limiting.
- Failed-login throttling (8 failures per 15-minute window per trusted-proxy-aware client IP).
- Optional XML-RPC and public-registration restrictions.
- SHA-256 baseline and daily scheduled change detection for WordPress root files, core, plugins and themes.
- Official WordPress core checksum comparison.
- Local security event history (bounded retention).
- Optional WPScan API lookups with fixed-version/introduced-version checks and explicit unknown applicability states.
- Explicitly approved runtime hardening with a saved settings snapshot and rollback.
- TOTP multi-factor authentication for standard WordPress password logins, encrypted secrets at rest and one-time recovery codes.
- Optional Cloudflare Turnstile CAPTCHA integration with server-side verification.
- Bounded heuristic malware scanning across WordPress core, third-party plugins, themes, must-use plugins, uploads, and bounded samples of posts and non-secret options. WP Guardian's own plugin directory is excluded from heuristic scanning to avoid matching its signature definitions; use file-integrity monitoring for that directory.
- Hash-verified file quarantine/restore that fails closed unless an external non-web-root directory is configured.
- Administrator dashboard for protection and monitoring.
- Disposable WordPress + MariaDB integration smoke-test workflow.

## Important setup

To enable optional integrations, configure credentials and a private quarantine directory in `wp-config.php` (never commit these values):

```php
define( 'SCWPG_WPSCAN_API_TOKEN', 'your-token-from-wpscan' );
define( 'SCWPG_TURNSTILE_SITE_KEY', 'your-turnstile-site-key' );
define( 'SCWPG_TURNSTILE_SECRET_KEY', 'your-turnstile-secret-key' );
define( 'SCWPG_QUARANTINE_DIR', '/absolute/path/outside/public-web-root/wp-guardian-quarantine' );
```

Never commit real credentials. WPScan may impose quotas and its coverage is not exhaustive. For Turnstile, define `SCWPG_TURNSTILE_SITE_KEY` and `SCWPG_TURNSTILE_SECRET_KEY`. For quarantine, create a writable directory outside both the WordPress installation and the web document root, ensure it is not group/world writable, then define `SCWPG_QUARANTINE_DIR` to its absolute path. If the plugin cannot prove the directory is outside web roots, quarantine refuses to move files.

## Installation

1. Download a validated ZIP from GitHub Releases when a release is published.
2. Upload it through **Plugins → Add New → Upload Plugin**.
3. Activate the plugin.
4. Open **WP Guardian → Protection & Monitoring**.
5. Start in firewall monitor mode. Create an integrity baseline only after verifying the installation is clean.

## Security and operational limitations

This project is not yet a feature-equivalent replacement for Wordfence or Solid Security (formerly iThemes Security). The firewall uses a bundled local heuristic ruleset; it is not a remotely managed vendor rules feed, reputation service or virtual-patching network. Rules can produce false positives and false negatives. Blocking mode can disrupt legitimate requests. Login throttling by IP can affect users behind shared NAT. Integrity checks compare against a local baseline, do not establish that the baseline is clean, exclude uploads/cache, and have bounded file limits. WPScan intelligence requires an API token and depends on third-party coverage and availability.

Malware heuristics are not proof of infection and can produce false positives or miss unknown malware. Quarantine is disabled by default and requires an externally configured directory outside both WordPress and the web document root. MFA does not cover application passwords or external authentication flows. Recovery codes are displayed once after enrollment and should be stored offline. CAPTCHA requires site/secret keys and a working Cloudflare verification endpoint. No independent third-party security audit has been completed. Automated CI and disposable WordPress integration tests do not constitute an independent penetration test. Validate on staging and retain verified backups.

## Remaining parity work (not implemented in 0.3.0-beta.1)

The following capabilities are required before claiming broad feature parity with mature security suites:

- Signature intelligence, deeper database-content scanning, false-positive tuning and vendor-verified malware definitions.
- Maintained managed WAF rules, IP reputation, allow/deny lists, trusted-proxy configuration, rate controls by account and endpoint, and carefully tested virtual patching.
- Broader MFA coverage for application passwords and external authentication flows, password policy, session controls, and recovery-safe account protection.
- Complete advisory range parsing, CVE/CVSS severity metadata and display, provider freshness checks, signed update feeds and automated advisory refresh.
- Scheduled full malware scans, notification delivery, downloadable reports, multisite support and broader server/PHP/WordPress compatibility coverage.
- A hardened remediation engine with per-action previews, verified backups, rollback tests and audit history.
- Independent third-party penetration testing and remediation of all accepted findings.

These are release gates, not claims about existing functionality.

## Languages

### English
WP Guardian is a modular security monitoring and hardening assistant for WordPress. It offers request inspection, login throttling, file integrity comparison, optional vulnerability intelligence and administrator-approved runtime controls.

### فارسی
WP Guardian در نسخهٔ بتای 0.3.0 مجموعه‌ای در حال توسعه برای پایش و تقویت امنیت وردپرس است. امکانات فعلی شامل فایروال محلی مبتنی بر قواعد تشخیصی، محدودسازی ورود، فهرست مجاز/مسدود IP، MFA مبتنی بر TOTP با کدهای بازیابی، CAPTCHA اختیاری Cloudflare Turnstile، اسکن اکتشافی بدافزار در فایل‌ها و نمونه‌هایی از پایگاه داده، قرنطینه و بازیابی فایل با کنترل هش، پایش یکپارچگی و اتصال اختیاری به WPScan است.

این نسخه هنوز از نظر پوشش امکانات هم‌سطح Wordfence یا Solid Security نیست. فایروال دارای feed مدیریت‌شدهٔ تجاری نیست و اسکن بدافزار مبتنی بر heuristic است؛ ممکن است خطای مثبت یا منفی داشته باشد. MFA فقط فرم ورود استاندارد وردپرس را پوشش می‌دهد. ممیزی مستقل شخص ثالث و تست نفوذ انجام نشده‌اند. پیش از استفاده عملیاتی، قابلیت‌ها را در محیط staging آزمایش کنید.

### Русский
WP Guardian 0.3.0-beta.1 — разрабатываемый набор средств мониторинга и усиления безопасности WordPress. Реализованы локальные правила проверки HTTP-запросов, ограничение попыток входа, списки IP, TOTP MFA с одноразовыми кодами восстановления, необязательная CAPTCHA Cloudflare Turnstile, эвристическое сканирование файлов и ограниченных выборок базы данных, карантин и восстановление файлов с проверкой хеша, контроль целостности и интеграция с WPScan.

Версия пока не эквивалентна Wordfence или Solid Security по полноте функций. WAF не использует управляемую коммерческую ленту правил, а эвристическое сканирование может давать ложные срабатывания и пропускать угрозы. MFA защищает только стандартную форму входа WordPress. Независимый аудит и тестирование на проникновение не проводились. Перед эксплуатацией протестируйте все функции в staging-среде.

## About SoroushTechCraft

- GitHub: https://github.com/soroushtechcraft
- Project: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian
- LinkedIn: https://www.linkedin.com/in/soroushsoleimani/

## Security review

- Internal self-review: [SECURITY-REVIEW.md](SECURITY-REVIEW.md)
- External audit and feature-parity release gates: [GitHub Issue #3](https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian/issues/3)

## License

GPL-2.0-or-later.
