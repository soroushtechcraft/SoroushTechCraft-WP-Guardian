# Security testing and assurance status

## Automated checks

The repository CI performs PHP syntax checks and provisions a disposable WordPress + MariaDB environment for integration smoke tests. The smoke tests exercise scanner output, file integrity change detection, malware heuristic detection, TOTP RFC 6238 verification, version-aware advisory matching, hardening and rollback. These checks are repeatable but are not an independent security audit.

## Runtime validation required before production

- Activate/deactivate on supported WordPress and PHP versions.
- Exercise administrator capability and nonce protections for every state-changing action.
- Validate firewall behavior behind reverse proxies and CDN layers; never trust forwarded IP headers unless the proxy is explicitly trusted.
- Verify login throttling does not lock out shared-NAT users or administrators.
- Test file baseline behavior on symlinks, unreadable files, large trees, multisite, and deployments that replace core/plugins.
- Verify WPScan API credentials, rate limits, provider response changes, cache expiry, and failure handling.
- Test remediation and rollback on a staging site with verified backups.
- Review performance on large installations and multisite networks.

## Assurance limitations

No independent third-party penetration test has been performed by this project. A GitHub Actions pass is not equivalent to a security audit. Firewall heuristics can produce false positives and false negatives. File hashes detect changes relative to a locally created baseline; they do not prove that the baseline itself was clean. Vulnerability lookups require a WPScan API token and are subject to provider coverage and availability.

Do not enable blocking mode or automated hardening on a production site without staging validation and a recovery path.
