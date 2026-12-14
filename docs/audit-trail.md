# Audit trail in the UI

Every action on a vault, an application or a token is written to a hash-chained audit log (see the
[operations runbook](operations-runbook.md#monitoring--health) for how the chain is verified and anchored). The page
**Audit trail** (`/amkeyward/audit`, in the Keyward navigation) shows that log to the people who may read it.

## What is recorded

- **Opened** — an entry, an application's data or a list was read (one line per read, as before).
- **Shown** and **Copied** — each time a person shows or copies a secret field in the browser, with the field in the
  «Detail» column: password, value, 2FA key or 2FA code of a vault entry; the value of an application key per
  environment. Showing in the edit form of an existing entry counts too. The user name is not recorded.
- **Created, changed, deleted, access granted or removed, release requested/approved/rejected, emergency access,
  exported** — the changes, as before.

A show is recorded **before** the value appears: if the record cannot be written, the value stays masked. A copy is
recorded right **after** the copy, because the browser allows the clipboard only directly after the click; a failed
record then shows an error.

## Who sees what

| Role | Sees |
|---|---|
| Every user | their own actions («My actions») and everything in their personal vaults («My personal vaults») |
| Vault manager (grant «Manage») | the trail of that vault and of each entry in it |
| Tenant admin | the whole tenant, the trail of any person («What a person opened»), every team vault; can verify the tenant chain |
| System admin | additionally verifies the personal chain (all personal vaults share one chain) |

Read access to a vault is not enough to see who else opened it. The personal chain is never shown to anyone but
the owner of the actions in it.

## Filters and links

- **Show**: my actions, my personal vaults, the whole tenant, a person, a vault, or one entry.
- **From / To**, **Action**, **Done by** (person, application token, AI agent, system) and **Area** (vaults,
  applications, AI agents, administration).
- The entry detail has a **scroll** icon («Audit trail») that opens the page filtered to that entry; the vault's
  «Manage» area has the same for the whole vault. Links: `/amkeyward/audit?item={id}&name={name}`,
  `/amkeyward/audit?vault={id}`, `/amkeyward/audit?person={userId}`, `/amkeyward/audit?scope=tenant|personal`.
- Names are resolved at read time. A person erased under GDPR shows as «(erased person)»; a deleted object keeps its
  id with «(deleted)».

An entry moved to another vault gets a new id: its earlier lines stay under the old id (tenant admins find both in
the whole-tenant view).

## Chain check and CSV export

- **Check chain** walks the tenant chain and reports the number of entries checked or the first broken entry.
- **Export CSV** writes the current selection (all pages, up to 50,000 rows) as UTF-8 with BOM:
  `OccurredAtUtc, Chain, Sequence, Action, ActorKind, Actor, Token, ResourceType, ResourceId, Resource, Container,
  Detail`. Cells that start with `=`, `+`, `-`, `@` are prefixed with an apostrophe so a spreadsheet does not run
  them as formulas. The export itself is recorded («Exported», object «Audit export», with the selection and row
  count).

## For hosts

`IAuditViewService` (registered by `AddKeywardInfrastructure`) offers the same queries for a host's own pages:
`GetAccessAsync`, `QueryAsync` (paged by sequence), `ListPeopleAsync`, `VerifyChainAsync` and `ExportCsvAsync`.
`IVaultService.RecordFieldAccessAsync` and `ISoftwareSecretService.RecordValueAccessAsync` record a show or copy
from a host's own UI; they accept only `AuditAction.Show` / `AuditAction.Copy` and the fields in `AuditedField`.
