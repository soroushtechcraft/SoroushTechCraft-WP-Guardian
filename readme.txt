=== SoroushTechCraft WP Guardian ===
Contributors: soroushtechcraft
Tags: security, scanner, hardening, site-health, security-audit
Requires at least: 6.2
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 0.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

A consent-first WordPress security health scanner with clear findings and practical recommendations.

== Description ==

SoroushTechCraft WP Guardian helps WordPress administrators review important security settings from a focused dashboard.

The first release provides read-only checks for:
* WordPress core update status.
* Plugin and theme update status.
* Debug configuration.
* The built-in theme and plugin file editor setting.
* Administrator account count for access review.
* A basic uploads-directory configuration hint.

Each finding includes a severity, evidence and a practical recommendation. The scanner does not automatically modify site files or settings.

== Important security note ==

No plugin can guarantee that a WordPress website is immune to compromise. Results depend on the hosting environment, web-server configuration, installed code and operational practices. A missing local rule is not proof of an exploitable weakness, and a present rule is not proof that the server enforces it.

Always keep verified backups and test changes in staging. This initial release is a security health assistant, not a replacement for a professional security assessment.

== Installation ==

1. Upload the plugin ZIP through Plugins > Add New > Upload Plugin, or copy the plugin directory to /wp-content/plugins/.
2. Activate SoroushTechCraft WP Guardian.
3. Open WP Guardian in the WordPress administration menu.
4. Select Run security scan.

== Privacy ==

The initial release runs checks locally and stores the most recent result in a user-specific WordPress transient for up to 24 hours. It does not intentionally transmit scan results to SoroushTechCraft or a third party.

== About ==

Built by SoroushTechCraft.

GitHub: https://github.com/soroushtechcraft
Project: https://github.com/soroushtechcraft/SoroushTechCraft-WP-Guardian

== Changelog ==

= 0.1.0 =
* Initial installable foundation.
* Read-only security health checks and administrator dashboard.
* Persian, English and Russian product documentation is being expanded.
