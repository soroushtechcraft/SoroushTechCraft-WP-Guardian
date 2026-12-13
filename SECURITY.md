# Security Policy

## Supported versions

Security reports are currently accepted for the latest code on the `main` branch. The project is in early development and has not yet undergone an independent security audit.

## Reporting a vulnerability

Please do not publish exploitable details in public issues. Use GitHub's private vulnerability reporting feature for this repository when available, or contact the maintainer through the GitHub profile.

Include the affected version/commit, WordPress and PHP versions, impact, and reproducible steps. Do not include real user data, credentials, or live-site secrets.

## Scope and limitations

WP Guardian is a security assistant, not a guarantee against compromise. Scanner findings may be incomplete and must be validated against the actual hosting and web-server environment. Never test destructive changes on a production site.

## Engineering expectations

- Validate capabilities and nonces for privileged actions.
- Sanitize inputs and escape outputs.
- Use prepared database queries when database access is introduced.
- Keep remote intelligence sources attributable and freshness-aware.
- Require explicit approval and a recovery plan before remediation.
