# Contributing

Thank you for helping improve SoroushTechCraft WP Guardian.

## Before opening a pull request

- Keep changes narrowly scoped and explain the security rationale.
- Follow WordPress PHP coding standards.
- Escape output, sanitize input and check capabilities/nonces.
- Do not add telemetry or external data transmission without explicit disclosure and consent.
- Add tests for new checks and remediation behavior.
- Never claim a check proves a site is secure; document its limitations.

## Security-sensitive changes

For firewall, authentication, file modification, database or repair features, include threat-model notes, failure behavior, rollback strategy and tests. Do not silently change site configuration.
