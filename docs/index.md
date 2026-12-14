# AM KEYWARD — Documentation

This folder holds the **end-user and operator documentation**. It is kept in sync with the
installed / user-visible features as they ship (the project is in early development, so it grows with
the implementation).

## Available now

- [Operations & KEK/DR runbook](operations-runbook.md) — key custody, backup/restore order, KEK rotation
  and compromise response, monitoring/health endpoints, break-glass, GDPR erasure.
- [Software-client API](software-client-api.md) — how a deployed app fetches its secrets with a token.
- [keyward command line](keyward-cli.md) — secrets for scripts, scheduled tasks, MCP servers and PowerShell
  (SecretManagement vault) with an app token kept in the Credential Manager / Keychain; moving a plain-text secrets
  file into Keyward without the values passing through an AI agent.
- [Agent API and MCP server](agent-api.md) — AI assistants working as a user: vault entries, and setting up
  applications for the software-client API (write-only, never app tokens); enabling it on a host.
- [Audit trail in the UI](audit-trail.md) — who opened, showed, copied or changed what; rights by role, filters,
  chain check and CSV export.
- [Version history](version-history.md) — earlier versions of entries and application values: what changed, view
  (audited), restore as a new version; the cleanup rule.
- [Emergency copy (KDBX)](emergency-copy.md) — every team vault and the application values as a KeePass file
  under a passphrase of its own: download, nightly copy, opening it without Keyward, the probe twice a year.
- [Database logins](database-logins.md) — the optional least-privilege runtime login: what the split does and
  does not buy, and when it is worth its operational cost.

## Planned sections

- **Getting started (operator)** — deploy the standalone app or embed the libraries; configure the
  database (Microsoft SQL Server) and the KEK provider.
- **User guide** — software credentials (projects, environments, API tokens) and personal & shared
  vaults.
- **Administration** — tenants, groups, roles, audit, recovery.
