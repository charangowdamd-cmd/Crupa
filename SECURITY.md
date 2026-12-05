# Security policy

## Reporting a vulnerability

Do not report suspected vulnerabilities in public issues. Use GitHub's private vulnerability reporting for this repository, or contact the maintainers through the private channel listed in repository settings. Include affected versions, reproduction steps, impact, and a suggested mitigation when available. Do not include real credentials or sensitive production logs.

## Scope and deployment

CRUPA is a local single-user triage tool by default and does not provide user authentication. Put the API behind an authenticated, access-controlled gateway before exposing it to a network. Protect SQLite volumes, configuration files, webhook environment variables, and GeoIP databases. Treat detections as indicators that require human review.

## Supported versions

Security fixes target the latest release. Users should upgrade after a fix is published.
