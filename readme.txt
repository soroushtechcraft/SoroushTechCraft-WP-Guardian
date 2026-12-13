=== SoroushTechCraft WP Guardian ===
Contributors: soroushtechcraft
Tags: security, firewall, scanner, hardening, file-integrity
Requires at least: 6.2
Requires PHP: 7.4
Stable tag: 0.3.0-beta.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A modular WordPress security monitoring and hardening assistant with request filtering, login throttling, file integrity checks and optional vulnerability intelligence.

== Description ==

WP Guardian provides:
* WordPress core, plugin, theme and configuration health checks.
* A local request firewall with bounded GET/POST inspection, IP allow/deny lists, trusted-proxy parsing and optional per-path rate limiting.
* IP-based failed-login throttling.
* Optional XML-RPC and public-registration restrictions.
* SHA-256 file integrity baselines and daily scheduled change checks for root, core, plugins and themes.
* Official WordPress core checksum verification.
* Bounded heuristic malware scanning for executable files in core, third-party plugins, themes, must-use plugins and uploads, plus bounded post and non-secret option samples. WP Guardian's own plugin directory is excluded from heuristic scanning and is covered by file-integrity monitoring.
* Administrator-approved quarantine and hash-verified restore (requires a directory outside web roots).
* Local security event history.
* Optional WPScan API vulnerability lookups (requires an API token).
* TOTP MFA with encrypted secrets and one-time recovery codes for standard WordPress logins.
* Optional Cloudflare Turnstile login verification (requires provider keys). 
* Explicitly approved, reversible runtime hardening controls with a settings snapshot rollback.

== Important limitations ==

This release is an evolving security suite, not a feature-equivalent replacement for Wordfence or Solid Security (formerly iThemes Security). The bundled firewall is not a remotely managed commercial WAF feed or reputation service; its heuristic signatures can miss attacks or create false positives. Blocking mode can disrupt legitimate traffic. File integrity results are relative to a baseline that must be created from a known-clean installation; they do not prove that the baseline is trustworthy. Uploads and cache directories are excluded, and file scans are bounded. Vulnerability intelligence depends on the WPScan API, a configured token, provider coverage and quotas.

Malware matches are heuristic indicators, not proof of infection. Quarantine is disabled unless a safe external directory is configured. MFA does not cover application passwords or external authentication flows. No independent third-party security audit has been completed. GitHub CI and disposable WordPress integration tests are not a substitute for an independent penetration test. Validate all controls on staging and keep a verified backup.

== Installation ==

Do not install the GitHub automatic Source code archive. It is not the curated plugin package. Following a hosting malware alert on 2026-12-13, this beta is under additional review. Do not install it on a production website until the hosting scanner's exact signature is identified and the distribution package is validated. Use only an isolated test environment in the meantime.

== Optional security integrations setup ==

WPScan: define SCWPG_WPSCAN_API_TOKEN in wp-config.php.
Cloudflare Turnstile: define SCWPG_TURNSTILE_SITE_KEY and SCWPG_TURNSTILE_SECRET_KEY in wp-config.php.
Quarantine: define SCWPG_QUARANTINE_DIR as an absolute writable directory outside both ABSPATH and the web document root. The directory must not be group/world writable. The plugin refuses quarantine if it cannot verify these conditions.

== Vulnerability intelligence setup ==

Define SCWPG_WPSCAN_API_TOKEN in wp-config.php using an API token obtained from WPScan. Do not paste API credentials into public issue reports or screenshots.

== Privacy ==

Firewall events and scan results are stored locally in WordPress options/transients. When vulnerability lookups are explicitly run, component slugs and version identifiers are sent to WPScan's API. No scan data is sent to SoroushTechCraft.

== About ==

Built by SoroushTechCraft.
GitHub: https://github.com/soroushtechcraft
Project: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian
LinkedIn: https://www.linkedin.com/in/soroushsoleimani/

== Changelog ==

= 0.3.0-beta.1 =
* Added heuristic malware scanning for executable files and bounded database content.
* Added administrator-approved file quarantine and hash-verified restore.
* Added TOTP MFA, one-time recovery codes and optional Cloudflare Turnstile login verification.
* Expanded local WAF request inspection, IP controls, trusted proxies and rate limiting.
* Added version-aware WPScan advisory applicability and additional integration tests.
* Added modular request firewall and failed-login throttling.
* Added SHA-256 integrity baseline and comparison.
* Added optional WPScan API vulnerability intelligence.
* Added explicitly approved runtime hardening and settings rollback.
* Added protection dashboard and disposable WordPress integration smoke tests.

= 0.1.0 =
* Initial installable foundation and read-only security health checks.
