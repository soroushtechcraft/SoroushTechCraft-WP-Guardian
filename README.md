# SoroushTechCraft WP Guardian

**WordPress Security & Hardening Suite**  
*Secure your WordPress. Stay in control.*

A modular, consent-first security assistant for WordPress. It is designed to inspect important security signals, explain findings with evidence, and later support carefully approved, reversible remediation.

> **Security promise:** No plugin can guarantee that a website has no exploitable path. WP Guardian aims to reduce risk through transparent checks, conservative defaults, secure engineering and verifiable testing.

## Current release: 0.1.0

The first installable foundation provides read-only checks for:

- WordPress core update status.
- Plugin and theme update status.
- Debug configuration and visible error output.
- Built-in theme/plugin file editor availability.
- Administrator account count for access review.
- A basic uploads-directory configuration hint.

Each finding has a severity, explanation and recommendation. The scanner does not modify site files or settings.

## Install

1. Download the ZIP from the repository Releases page (release packages will be published after validation).
2. In WordPress, open **Plugins → Add New → Upload Plugin**.
3. Upload the ZIP, install and activate.
4. Open **WP Guardian** in the administration menu and run a scan.

For development, place this repository's plugin directory in `wp-content/plugins/soroushtechcraft-wp-guardian/`.

## Roadmap

- [x] Installable plugin foundation and branded admin dashboard.
- [x] Read-only initial security checks.
- [ ] File integrity monitoring and baseline management.
- [ ] Vulnerability intelligence with source attribution and freshness metadata.
- [ ] Login protection, rate limiting and event audit trail.
- [ ] Guided hardening recommendations.
- [ ] Explicitly approved remediation with preflight checks, backups and rollback.
- [ ] Automated tests, compatibility matrix and WordPress.org release preparation.

## Languages

### English
WP Guardian helps administrators understand WordPress security posture through transparent, read-only checks. Findings are evidence-based and include actionable recommendations. Automatic changes are intentionally not part of the initial release.

### فارسی
SoroushTechCraft WP Guardian افزونه‌ای برای ارزیابی وضعیت امنیتی وردپرس است. نسخهٔ آغازین، تنظیمات و نشانه‌های مهم امنیتی را به‌صورت فقط‌خواندنی بررسی می‌کند و برای هر یافته، سطح ریسک، شواهد و پیشنهاد عملی ارائه می‌دهد. در این نسخه هیچ تغییری بدون اطلاع مدیر روی سایت اعمال نمی‌شود.

### Русский
SoroushTechCraft WP Guardian — помощник для оценки безопасности WordPress. Первая версия выполняет проверки только для чтения, показывает уровень риска, фактические признаки и рекомендации. Автоматическое изменение файлов и настроек в начальной версии не выполняется.

## About SoroushTechCraft

Created by **SoroushTechCraft**.

- GitHub organization/profile: https://github.com/soroushtechcraft
- Project repository: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian
- LinkedIn: official profile URL will be added before the public release.

## Development principles

- Least privilege and capability checks.
- Nonce-protected administrative actions.
- Escape output and sanitize request data.
- Read-only by default; explicit consent for future remediation.
- No unsupported claims of complete protection.
- GPL-2.0-or-later licensing.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
