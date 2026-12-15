# Security

carom is a network daemon, so security reports are welcome.

Please report vulnerabilities privately through GitHub's "Report a vulnerability" button on the Security tab of this repository, not in a public issue.

This is a one-person project with no users yet, so there is no response-time commitment; reports are read and answered on a best-effort basis. The supported version is the latest tag.

Useful context for a report: carom parses untrusted input in `internal/proxy` (SOCKS5, HTTP, UDP headers), `internal/upstream` (target validation) and `internal/acl`; each has fuzz targets (`make fuzz`). Known limits are listed in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#known-limits).
