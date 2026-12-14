# Version history

Every change to a vault entry or to an application value stores a new, separately encrypted version. The version
history shows those versions and lets you bring an earlier one back.

## Vault entries

Open an entry and expand **Version history**, then **Show history**. Each line shows:

- the version number (the current one marked «current»),
- when it was stored and by whom,
- **what changed** against the version before it: URL, user name, password, 2FA key or note for a login; «value»
  for any other entry type. A rename or a folder move stores a version with the same content («no content change»).

The list never contains a value. Two actions per earlier version:

- **View** (eye) shows that version's fields. The view is recorded in the audit trail («Opened», object «Entry
  version», detail «version n») and is masked again after a short time, like a revealed password.
- **Restore** stores that version's content as a **new** current version (after a confirmation). Nothing is
  overwritten: the history keeps every version, and the audit trail records «version n restored». The entry's name
  and folder are not part of a version and stay as they are. A change made by someone else meanwhile is detected
  and nothing is restored.

Viewing needs read access to the vault, restoring needs write access. AI agent tokens have no access to the version
history: an agent still gets a value only through a reveal request.

## Application values

On an application's **Data** tab, the **history** icon next to a value opens the versions of that environment's
value, with the same view and restore actions (software operators: tenant admins and software managers). Audit:
«Opened» of «Application key version» with «Production: version n», restore as «Production: version n restored».

## Cleanup rule

The daily retention job removes earlier versions (decision T2351 A+):

- only the **10** newest versions are kept, the current one included (`Keyward:Retention:VersionHistoryMaxVersions`),
- a version **replaced more than 365 days ago** is removed (`Keyward:Retention:VersionHistoryMaxAgeDays`) — counted
  from its replacement, so a password that stayed current for years can still be restored right after it was
  overwritten,
- whichever limit removes first; `0` switches a limit off. The **current version is never removed**.

Each cleanup writes one audit entry per tenant (and per personal-vault owner): «Deleted», object «Version history»,
«cleanup: n earlier version(s) removed». Version numbers keep counting after a cleanup.

## For hosts

`IVaultService.GetItemHistoryAsync`, `GetItemVersionAsync`, `RestoreItemVersionAsync` and
`ISoftwareSecretService.GetValueHistoryAsync`, `GetValueVersionAsync`, `RestoreValueVersionAsync`. The history
entries (`VersionHistoryEntry`) name changed fields (`VersionField`) and never carry a value. `VersionHistoryPanel`
is the reusable Blazor component behind both screens.
