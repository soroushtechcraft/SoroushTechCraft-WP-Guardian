# Hosting malware alert — 2026-12-13

**Status:** Under investigation. No clean bill of health is issued.

## Evidence supplied by the site owner

The hosting provider reported that its server security system blocked an upload to:

`/wp-content/uploads/2026/12/SoroushTechCraft-WP-Guardian-bdf3440d19685a6971d542cb4ef872c677a9630b.zip`

The reported upload handler was WordPress core's `wp-admin/update.php`. The report supplied the timestamp and uploader IP but did not include the malware engine name, signature identifier, matched file inside the archive, or a detection excerpt.

## Confirmed packaging mistake

The previously recommended URL was GitHub's automatic commit Source code archive. That archive is a repository snapshot, not the curated WordPress plugin distribution ZIP. It contains development/repository material in addition to the plugin files. It should not have been recommended as the installation package.

The repository's packaging workflow did successfully build a curated plugin ZIP. The Actions artifact download itself is an outer artifact container; extracting it reveals the actual installable ZIP. The outer artifact must not be uploaded to WordPress.

## Static review observations

A copy of the Actions artifact was downloaded and inspected. The inner plugin ZIP contains the plugin entry point, its PHP modules, admin CSS and readme. PHP lint passed for all included PHP files in the local review.

A source review found:
- The malware module contains heuristic signature strings such as database search terms for `eval(`, `base64_decode`, `gzinflate` and `shell_exec`. Those are detection indicators, not calls to execute those functions. A hosting scanner may nevertheless flag the source text; this is only a hypothesis until the hosting vendor provides its exact signature.
- The authentication module uses base64 decoding as part of decoding AES-GCM encrypted MFA-secret storage. This is not dynamic PHP execution.
- No direct calls to `eval()`, `shell_exec()`, `system()`, `exec()`, `passthru()`, `proc_open()` or `popen()` were found in the inspected PHP distribution files.
- The plugin source does not register a custom file-upload endpoint. The reported `wp-admin/update.php` path is a normal WordPress plugin installation/update handler.

These observations do **not** prove that the package is safe, nor do they identify the host's detection signature.

## Required next evidence

Before another upload or installation, obtain from the hosting provider:
1. Malware engine / scanner name and signature ID.
2. Exact member path inside the ZIP that triggered the alert.
3. Matched rule or a redacted detection excerpt.
4. Whether the event was only an upload block or whether any extracted file was written/executed.
5. Confirmation whether the source ZIP was quarantined and whether any other site files were modified.

Do not re-upload the flagged archive while this information is outstanding. Preserve the original alert, quarantine record and relevant server logs.

## Release gate

A new distributable package must not be labelled host-compatible until the exact detection is understood, the cause is addressed without obfuscating or weakening security controls, PHP/static checks pass, the curated ZIP is inspected, and it has been tested on a disposable WordPress environment. A hosting vendor false-positive exception, if appropriate, must be based on the vendor's exact signature and review.
