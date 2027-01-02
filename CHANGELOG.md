# Changelog

All notable changes to this project are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is pre-1.0.

## [Unreleased]

## [0.45.0-preview] - 2027-01-02

### Added
- Start page: when an AI agent asks to see a secret, the request stands first under «Needs attention», with the time it was asked,
  the time left, «Approve» and «Reject».
- AI agent tokens: «Approvals of the last 30 days» lists every request — when, which agent, vault, entry and field, the reason,
  and whether it was approved, fetched, rejected or ran out.

### Changed
- AI agent tokens: requests and what was just decided stand on top of the page and count down; before, the confirmation appeared
  below everything else. A decided request stays there for five minutes and says whether the agent fetched the value.
- **BREAKING:** `IRevealRequestService` has a new member, `ListHistoryAsync`. Only who implements the interface has to add it.

## [0.44.5-preview] - 2027-01-02

### Fixed
- The icons in the head of a page are less pale; they had 2.6:1 in some colour themes.

## [0.44.4-preview] - 2027-01-02

### Changed
- Every colour theme is readable, light and dark: text on buttons, links, secondary text and the two vault colours reach 4.5:1. The
  sample themes Pastel, Amber and Ocean of the reference shell have a darker button colour.
- A host that has its own text tones (`--primary-text`, `--success-text`, `--destructive-text`, `--warning-text`, `--info-text`) is
  asked for them first.

## [0.44.3-preview] - 2027-01-01

### Changed
- The version and the introduction of the provisioning report are less pale.

## [0.44.2-preview] - 2027-01-01

### Changed
- Small text in a theme's colour is easier to read: the section in the page head, menus, links, badges, state labels and
  secondary text take some of the text colour, darker in light mode, lighter in dark mode. Measured on every page in two
  coloured themes: 4.5:1 or more, except on a filled button, whose two colours both come from the host's theme.

## [0.44.1-preview] - 2027-01-01

### Added
- `--kw-field-border` and `--kw-field-bg`: a host that styles every field by element selectors sets them, so that Keyward's
  selects and text boxes match the inputs (README, Theming).

### Fixed
- The values of a key were squeezed on many desktops: the field for a new value showed half a word and a renewal date ran
  into the next column. Where the five columns do not fit, every environment is now a card with two facts beside each other.
- A dark bar behind «Add a note» under the mouse, and on a phone after a tap.
- «Applications» was broken inside the word on the start page of a phone.
- «Delete…» stood lower than «Save» in the details of a client token.
- Who may only read a vault was told to create an entry.

## [0.44.0-preview] - 2027-01-01

### Added
- **The pages that are not opened every day start with a description** of what they are for: emergency copy, default
  environments, emergency access, audit trail, groups and AI agent tokens. It is open at first; closed once, it stays closed
  in that browser. It replaces the «?» in the page head there.
- «Add folder» beside «Add entry» in a vault, and in the folder menu; until now only in the vault's settings.
- A group can be created from the group menu too.

### Changed
- **What makes something new is a captioned button in the head of its list**, no longer a tile among the vaults, applications
  and groups. A new vault, folder, application, group or environment asks for its name right there: Enter creates it, Escape
  cancels. A member is added from the head of the member list, an emergency access requested from the head of the open requests.
- **Emergency copy**: below the description, download, nightly copy and recent copies start closed; closed, they still say
  whether the nightly copy runs and when the last one was made. A stored passphrase is replaced on request instead of by
  always open fields.
- **Default environments**: the list starts closed and names the environments in its title; «Customize» and «Add environment»
  are in its head.
- **Setting up an AI agent**: numbered steps with a title each, every command in a box of its own with its copy button; .NET
  is the first step. The scripts for an app token look the same.
- A page without any group, application or vault says so once instead of twice.

### Fixed
- The numbers of the set-up steps and the bullets of the import errors were missing in hosts whose CSS reset removes them
  (Tailwind).
- The distance between the areas of the AI agent token page was twice that of the other pages.

## [0.43.1-preview] - 2027-01-01

### Changed
- The section menu is in the head of the start page too, at the same place as on every other page.

## [0.43.0-preview] - 2027-01-01

### Added
- **Vault, folder, application and group are menus in the page head**, like the section: every other one is two clicks away,
  with its number of entries; a new vault, application or group can be created from there too.
- A folder can be moved to another folder or vault in its settings; until now only by dragging it.
- The start page groups what was used last by vault and application, or by time (today, yesterday, earlier). A button
  switches, the browser remembers the choice.

### Changed
- **No list beside the content any more**: the vaults, applications and groups pages first show everything as a list across
  the page, then only what was picked. The folders of a vault are above its entries at every screen width; entries and
  folders are dragged onto them there.
- **Start page**: the sections beside the administration, each in a card of its own; below them «Needs attention» on the left
  and «Last used» on the right. On a phone the administration comes last.
- **Search results are on the left**, on the vaults and the applications page; the picked entry has the whole height beside
  them. The list has its own width, which can be dragged and is remembered. On a phone the results stay above the opened
  entry.
- The help text of a page, the default environments and the profile (reference shell) use the full width.

## [0.42.3-preview] - 2026-12-31

### Changed
- **The area a page is opened for starts open** instead of everything collapsed: open requests (now first) and the history on
  the emergency access page, the requests per day in an application's statistics, the own AI agent tokens. An area someone
  opened or closed before keeps the state remembered in that browser.
- **A group shows its members first**, then «Add member»; renaming and deleting come last.
- Reference shell: signing in, registering, resetting a password, accepting an invitation and confirming an e-mail address are
  a card in the middle of the page, without the empty sidebar (new `AccountLayout`).
- Reference shell: on a phone the menu is one line, the product name with the entries as icons.
- Select fields look the same in every browser: white, with their own arrow and as tall as the fields beside them
  (Safari showed them grey and taller).
- The state of a monitored client token is translated: «Läuft» / «Ausgefallen» instead of «Up» / «Down» (also in
  French, Italian, Spanish and Portuguese).
- An alert in an application's statistics shows its whole sentence, a seen IP address its whole value.
- Reference shell: the account forms use the page's font on their buttons and keep a distance between caption and field.

### Fixed
- Reference shell: the button that collapses the sidebar did nothing, because the shell is rendered statically. It works now
  and the browser remembers the state.
- Reference shell: an empty field on an account form was reported in English in every language; the browser names it now, in
  its own language and before anything is sent.
- On a phone the access log, the list of emergency copies and the shell's user list cut off their last columns, in the
  user list also the actions. Every row is a block there now.
- On a phone a long section name («Default environments», «AI agent tokens») ran under the «+» button.
- On a phone the arrow of a client token or monitored token wrapped onto a line of its own.
- The monitoring list left an empty space below its last row.
- Emergency copy: too much space above each heading, and none between «stored» and the name behind it.
- Emergency access: the vault field and the reason touched each other.

## [0.42.2-preview] - 2026-12-31

### Changed

- **«Add entry» and «Add secret» sit at the list they add to**, not beside the buttons of the entry or key that happens to be
  open. They are off while a form is open, so a click cannot drop what was typed.
- **The 2FA key of a login is a text box** that grows with its content, still masked until the eye is clicked: an otpauth link is
  far longer than one line. A key or link that was copied with line breaks is read as one.
- **The access log of an entry has its name on the button**, not only an icon (a phone keeps the icon).

## [0.42.1-preview] - 2026-12-31

### Changed

- **Personal and team vaults are two coloured areas in the vault tree**, each with a readable heading («just for you»,
  «shared with others»), instead of two small grey labels. Each area has its own «+», which already sets the kind of the new
  vault; the single «New vault» row below the tree is gone. The vault that is open stands out more clearly. The switch
  «Personal / Team» of a new vault uses the same two colours. Hosts can set them with `--kw-personal` and `--kw-team`.

## [0.42.0-preview] - 2026-12-31

### Added

- **A start page** (`/amkeyward`): a tile per section, the entries and keys the user opened last, and what needs attention —
  key values due for rotation, application tokens and own agent tokens that run out within 30 days or already have. Only what is
  still within the user's reach is listed.
- **Every section is two clicks from every other:** the head of each page shows where the user is («Start › Vaults › IT ›
  Server 1»), and the section name is a menu of all sections.
- **«+ New»** at the top right of every page creates an entry, a vault, an application or an agent token; an entry's vault can
  be picked in the form.
- For hosts: `KeywardUiOptions.ShowSection` narrows the sections to the host's own roles, `ManagementLinks` adds the host's
  own administration pages to the menu, and `IStartPageService` delivers the data of the start page.
- A migration adds an index to the audit trail for «last used» (`AuditActorIndex`).

### Changed

- **BREAKING (hosts):** `KeywardNav` renders one link, to the start page, instead of a grouped list; `.nav-group-label` is no
  longer used. `KeywardPageHeader` takes `Section` instead of `Title`. Hosts that hid pages by role in their own menu set
  `ShowSection`.
- **Phone: one level at a time** — the list, then what was picked, with a back arrow — instead of everything stacked.
- **«Save» stays on screen** in the forms for entries, keys and agent tokens, however long they are.
- **A search keeps its results.** On the vaults and the applications page a hit opens below the result list, which stays with
  the search text, and the open hit is marked; the next hit is one click away. Clearing the search leaves the user at the entry, in
  its vault and folder. Picking a vault, folder or application in the tree ends the search (before, the results went on
  covering what was picked).
- **One search over vaults and applications,** in the head of every page; it stays when a hit leads to the other page. The extra
  filter fields above the vaults, the entries and an application's keys are gone, and vaults are found by name as well.
- **A vault lists all of its entries**, each with its folder; before, only those without a folder were shown and counted.
- **The values of a key are cards, one per environment,** wherever the panel is too narrow for the table (phone, laptop). A shown
  value can be read in full, line breaks included.
- The introduction of every page moved behind the question mark in the page head, so the page itself starts at the top.
- Notes and reasons are text boxes that grow with their content (entry note, token note, break-glass request).
- On touch devices everything to tap is at least 44 px high, and fields no longer make iOS zoom in.
- The open entry is marked in the entry list, and a link to an entry in a folder opens that folder.

### Fixed

- **A value with several lines keeps its line breaks.** The value fields of an application's keys were one-line inputs, which drop
  the line breaks of a pasted certificate or JSON without a word; they are text boxes now. A line break copied along at the end
  of a one-line value is removed.
- «Save» is available while typing a new value, key or entry name, not only after leaving the field.
- **Phone: all tabs of an application can be reached.** Those beyond the screen (client tokens, monitoring, statistics) were cut
  off; the tabs wrap now. The values of a key scroll inside their card instead of leaving the screen, rows with many facts
  (environments, client tokens, monitoring) wrap so the name and the buttons stay visible, and the tree makes room for the
  results while a search is on.
- The object column of the audit trail had no space between the kind and the name («EntryServer 1»).
- Buttons and fields use the page's font in every host, and names in lists and trees are no longer cut off at the bottom.

### Security

- Microsoft packages 10.0.12 → 10.0.16: closes two denial-of-service advisories (CVE-2026-136568, CVE-2026-136581). A host also
  needs the ASP.NET Core runtime 10.0.16.

## [0.41.3-preview] - 2026-12-28

### Changed

- **Who may only read a team vault is no longer offered what would be refused.** Adding, editing, moving and deleting
  entries, folders, the import and restoring an earlier version are shown to who may write only (`VaultSummary.CanWrite`);
  a reader without anything to set sees no settings tab, and the move targets are the vaults one may write to.

### Fixed

- **A link to an entry that is gone, or that one may not read, says so.** `/amkeyward/e/{code}` ended silently in the list
  of vaults, and `/amkeyward/vaults?item={code}` showed the refusal of the service, which told that the entry exists. Both
  now show the same notice for «does not exist» and «no access».

## [0.41.2-preview] - 2026-12-28

### Fixed

- **The vault page opens for users who may only read or write a team vault.** Opening such a vault, or an entry by its link,
  ended with the error page: the page always loaded the list of who has access, which needs Manage. That list, sharing,
  renaming and deleting are now shown to who manages the vault only (`VaultSummary.CanManage`), and an entry that cannot be
  opened from a link is reported on the page instead of ending it.

## [0.41.1-preview] - 2026-12-15

### Fixed

- **The nightly emergency copy is written once a day again, not every half hour.** The job recognised today's copy by
  the tenant's name in the file name, and the name it read across tenants did not match the one written (seen on both
  hosts on 15.12.2026): every check wrote a new copy, and keeping 14 copies then deleted the older days within hours.
  A copy is now recognised by the tenant id alone (`keyward-*-{id8}-{date}`), old copies are pruned by the time stamp
  in the name (so a renamed tenant's copies sort right), and the job also remembers per tenant which day it last
  wrote, so it never writes twice a day even when the directory cannot be listed.
- **Concurrent stores of one application value no longer fail with «is being changed concurrently».** A store without
  a precondition («last write wins») now retries up to 8 times with a short, growing, random wait (10 ms up to 640 ms,
  under 2 s in all) instead of 3 times at once: each round of a race has one winner, so four writers starting together
  could exhaust 3 immediate attempts. Also the cause of the intermittently red integration test since 05.12.

## [0.41.0-preview] - 2026-12-14

### Added

- **Audit trail page** (`/amkeyward/audit`, decision T2350 A+). Shows the hash-chained audit log: «my actions», «my
  personal vaults», and — for tenant admins — the whole tenant and «what a person opened»; vault managers see their
  vaults and each entry («who opened this entry»). Filters for period, action, actor kind and area; paging; names
  resolved at read time (erased persons and deleted objects marked). **Check chain** for tenant admins (the
  personal chain for system admins). **Export CSV** of the selection (formula-safe cells), itself recorded in the
  log. Links from the entry detail and the vault's «Manage» area. See `docs/audit-trail.md`.
- **Showing and copying are recorded one by one**: new audit actions `Show`, `Copy` (field in the detail: password,
  value, 2FA key, 2FA code) and `Export`. The vault detail view, the edit form of an existing entry, the 2FA code and
  the application «Data» tab record each show and copy. A show is written before the value appears (no record, no
  value). Hosts use `IVaultService.RecordFieldAccessAsync` / `ISoftwareSecretService.RecordValueAccessAsync`.
- `IAuditViewService` for hosts' own audit pages.
- **Version history** for vault entries and application values (decision T2351 A+). The list shows each version
  with who stored it and which fields changed (URL, user name, password, 2FA key, note; «value» otherwise) — never a
  value. **View** opens an earlier version (audited, masked again after a short time); **Restore** stores it as a
  new current version (audited «Restored v{n}», guarded against concurrent changes). Not available to AI agent
  tokens. See `docs/version-history.md`.
- **Cleanup rule** in the daily retention job: keep the 10 newest versions and none replaced more than 365 days ago,
  whichever first; the current version is never removed (`Keyward:Retention:VersionHistoryMaxVersions`,
  `VersionHistoryMaxAgeDays`, 0 = off). One audit entry per pruned tenant / personal owner.
- Versions record who stored them (`CreatedBy`, migration `VersionCreatedBy`; older versions show «—»).
- **Emergency copy** (`/amkeyward/emergency-copy`, decision T2352 A+): every team vault (folders as groups) and the
  application values (default: Production) as a **KDBX 4** file under a passphrase of its own (at least 20
  characters; **Generate** offers one for paper). It opens in KeePass / KeePassXC without Keyward, its database or
  the KEK. Personal vaults are never included. Tenant admins only; each download is audited (`Export`) and mailed to
  every tenant admin. Each file is read back before it is handed out or kept. Own KDBX writer/reader (AES-256-CBC,
  AES-KDF with 2 million rounds, HMAC blocks), checked independently with `pykeepass`. See `docs/emergency-copy.md`.
- **Nightly emergency copy** to a directory (e.g. the NAS): `Keyward:EmergencyCopy` (`Enabled`, `Directory`, `Hour`,
  `KeepCopies`, `Environments`, `AesKdfRounds`; off by default). Per tenant once a day after a tenant admin stored
  the passphrase (sealed by the KEK, table `EmergencyCopySettings`, migration `EmergencyCopySettings` with RLS);
  catches up after downtime, keeps the last 14 copies, audits each copy as a system action and mails failures.
  KEK rewrap and the KEK-integrity check include the stored passphrase. Runbook: «Emergency copy» with the restore
  probe twice a year.
- `IEmergencyCopyService`; `IKeywardAlertPresenter.NotifyEmergencyCopyAsync` (default: no mail — embedding hosts
  implement it to tell their tenant admins). The standalone shell lists the page under Administration; embedding
  hosts add a link to `KeywardRoutes.EmergencyCopy` in their own admin navigation.

## [0.40.0-preview] - 2026-12-13

### Added

- **Link to one application key.** `/amkeyward/applications?app={id}&key={key}` opens that key on the «Data» tab and
  scrolls it into view; `&env={environment}` also puts the cursor into that environment's «new value» field. The key
  is URL-encoded (`Bexio%3AApiToken`); `key` implies `tab=data`. An unknown key or environment opens the tab with a
  short notice instead of an error. The link is not a credential: without access to the application nothing opens,
  a read-only member sees the environments only, and no value is ever revealed by a link. `?app=` / `&tab=` links work
  as before. Build links with `KeywardApiDefaults.ApplicationLink(applicationId, tab, key, environment)`.
- **Everything that knows the key links to it:** the agent API (`create_secret_key`, `set_secret_value`,
  `set_rotation`, per key in `list_applications`, SecretValue entries of `list_expiring`) and every value line of the
  rotation notice (30/20/10 days, then daily). `KeywardSecretExpiryLine` carries the `ApplicationId` for hosts with
  their own presenter; `BrandedEmailContent.ParagraphLinks` renders a paragraph as a link.
- **«Copy link»** in the key's header and per environment on the «Data» tab. The address bar follows the selection
  (application, tab, key), so a copied address always shows what is on screen.

### Fixed

- **MCP reveal: the clipboard error now says what is actually wrong.** It used to report «in use by another
  application» even when Windows denied the clipboard to the whole session and no application held it. The message
  now names the holding process when there is one, says «blocked for this whole session» on access denied without a
  holder, and always carries the Win32 error code (decision T1144 A).

## [0.39.1-preview] - 2026-11-11

### Fixed

- **On Linux and macOS two writers could fork the break-glass trail and the audit anchors.** .NET maps the file
  share mode to an advisory *shared* lock there, so the exclusive write lock of 0.39.0 only held on Windows. Writers
  now serialize on a companion file `<trail>.lock` with an exclusive lock on every platform; readers still read the
  trail meanwhile.
- The integration tests run the same on a CI runner without `DOTNET_ENVIRONMENT` as on a developer machine.

## [0.39.0-preview] - 2026-11-11

Fixes from the third, code-level security review (all findings, decision T1060 B). Upgrading hosts: read the
**BREAKING** lines first.

### Added

- **Invite-only registration in the reference shell** (default, `Keyward:Registration:Mode` = `InviteOnly`). The
  first account on an empty installation becomes System Admin; everyone else is invited by e-mail from the admin user
  page with a single-use, short-lived set-password link (`InvitationLifetimeHours`, default 48). `Open` lets anyone
  register and is meant for demos only. The shell also gets an access-denied page and its texts in six languages.
- **KEK re-wrap job** (`KekRewrapService`): after a key rotation it moves every stored data key to the current KEK in
  audited batches, without decrypting a single value. A KEK can now actually be rotated.
- **Break-glass trail verification** and **out-of-band audit-chain anchors** (`audit-anchors.jsonl` next to the
  break-glass trail): deleting entries from the end of the audit chain, or restoring an older database copy, is
  detected. The ops monitor runs both and the health check reports them.
- **Single-instance detection.** A second instance on the same database logs an error and
  `KeywardSingleInstanceHealthCheck` reports Unhealthy (decision T1062 A: one instance per database is the supported
  deployment).
- **Account deletion with a 90-day retention** (`IKeywardAccountDeletion`): the user is disabled at once, personal
  vaults are removed after `Keyward:Retention:PersonalVaultRetentionDays` (default 90); enabling the user again
  cancels it. Old reveal requests are purged after 30 days. «Delete» in the reference shell's user administration
  uses it: the account shows «Deleted» with the date its personal vaults are kept until, and «Enable» restores it.
- **Agent tokens show when and from where they were last used** (time and client address on «AI agent tokens»), and
  an agent's listing and searching of vaults is audited.
- `/health/ready` reports a second instance running on the same database.
- **One «expired» notice** for a secret value whose rotation date has passed.
- `ExpiresOn` gives a secret's rotation date as the calendar date the user entered.

### Changed

- **BREAKING:** the reference shell refuses to start without an explicit `ASPNETCORE_ENVIRONMENT` /
  `DOTNET_ENVIRONMENT`, and outside Development without `ConnectionStrings:Keyward`, an https `Keyward:PublicBaseUrl`
  and Windows (the KEK is a DPAPI-protected file in `Keyward:Kek:Directory`, default
  `%ProgramData%\Ardimedia\Am.Keyward\kek`). The plaintext development key file is used in Development only.
- **BREAKING:** `Keyward:BreakGlass:SinkFilePath` is required outside Development; the host refuses to start without
  it. The reference shell defaults it next to its KEK file.
- **BREAKING:** the reference shell maps the agent API only with `Keyward:Agent:Enabled` or
  `Keyward:Agent:AllowedNetworks`, and an unrestricted agent API logs a startup warning.
- **BREAKING:** the management API's secret read and token list require the tenant-admin or software-manager role;
  its state-changing calls need `Content-Type: application/json` or the `X-Keyward-Request` header (otherwise 415).
- **BREAKING:** `amkeyward-mcp`, `keyward` and `Am.Keyward.Client` require https (http only to localhost; the library
  can opt out with `AllowInsecureHttp`, which is insecure). `amkeyward-mcp` reads the KEYWARD address only from
  `Keyward__ServiceUri`, never from a file in the working folder.
- **BREAKING:** the MCP tool `update_item` requires `versionId`.
- **BREAKING:** an entry's version (`VersionId`, the ETag) is now its revision and changes on renames and moves too;
  `UpdateVaultItemCommand` takes an optional expected version. Saving an entry in the UI no longer overwrites
  someone else's change: the current version is shown with a conflict message.
- **BREAKING:** `ITokenAccessMonitorService` has a new member `MinimumMaxSilenceMinutes`; the monitor editor shows and
  enforces the minimum allowed silence.
- **BREAKING:** `keyward run --all` / `keyward env` refuse key names that would set loader, interpreter or shell
  variables (`PATH`, `LD_PRELOAD`, `DOTNET_*`, `NODE_OPTIONS` …) unless `--allow-name` lists them.
- The Keyward UI takes its colours from the host's am.ui design tokens (`--card`, `--border`, `--primary`, …) and
  falls back to its own palette (decision T1063 A).
- Reveal requests — on «AI agent tokens» and in the notification mail — show the entry's name at request time, its
  earlier name after an agent rename, and flag later changes; a token may have at most 3 undecided requests (more
  answer 429) and a repeated one is reused. Secret-expiry mails say «expired» for values past their date.
- Moving an entry to another vault keeps its history.
- Expiry notices count calendar days and catch up a missed 30- or 20-day notice; the heartbeat silence has a minimum.
- Audit-chain verification runs incrementally every hour and in full daily, without loading the chain into memory.
- The session cookie lasts 8 hours (sliding); a lockout lasts 15 minutes; the demo project is seeded only in
  Development or with `Keyward:SeedDemo`.
- The vault export is a single «Download CSV» button; revealed secrets hide again after 30 seconds; an issued token
  leaves the page after 5 minutes or on «Close».

### Removed

- The leftover `SoftwareClientTokenExpiryService` (expiry notices come from `TokenExpiryNotificationService`).

### Fixed

- **Expiry and alert notices were sent again on every run** for every recipient after the first one.
- Secret-expiry mails showed the next day east of UTC.
- Heartbeat monitors went Down when token statistics were switched off.
- Two first starts on one key folder could each keep a different key; the second key was lost on restart.
- The key-ownership check is retried after a database outage at startup, and re-run by the ops monitor.
- A key ring can open values stored under legacy unqualified KEK ids.
- A torn last line no longer blocks the break-glass trail, and two writers can no longer fork it.
- Management and agent endpoints answer 400/403/404/409/429 instead of 500; the agent vault tree works for personal
  vaults; entry names over 256 characters are refused with 400.
- Creating an application or environment no longer leaves it without tokens when a save fails; concurrent saves of
  a value and of shares no longer fail or duplicate; version numbers cannot collide after pruning.
- Deleting a folder while an entry is added to it can no longer leave the entry pointing at a missing folder.
- Reads no longer load the whole version history.
- `keyward import` sets a new key in several environments; sub-path installations work in `amkeyward-mcp` and
  `keyward`.
- Configuration provider: an HTML page answered with 200 no longer crashes an optional host, a rejected token is not
  retried, startup is bounded (`StartupTimeout`, 20 s), `Reload()` is safe, reloads have jitter, a caller's handler is
  not disposed.
- The heartbeat tolerates a malformed address; MCP timeouts give a clear message; `keyward` prints one line with a
  documented exit code instead of a stack trace.
- A failed load or search in the UI shows an error instead of breaking the page; a late search result no longer
  overwrites a newer one; pending reveal requests keep refreshing after a database hiccup; dates are shown in your
  time zone; missing French, Italian, Spanish and Portuguese texts; hard-coded English in the shell; `lang` followed
  no culture.
- **Title and count in the tab bar of «Applications» and the vault workspace are styled again.** The name is cut
  with an ellipsis and the count stays quiet instead of pushing the name out; the rules never reached the two spans.
- **The search heading on «Applications» has its spacing** (it borrowed rules from the vault page, which do not
  apply there), the list of shares scrolls sideways on a narrow screen instead of widening the page, and the token
  row no longer overflows on a phone.
- **Error texts on the sign-in, registration, reset and confirmation pages are readable in dark mode** and are
  announced to screen readers.

### Security

- **The management API handed plaintext application secrets to any tenant member**; reading values and listing
  tokens now needs the operator role (the list of applications stays visible to members, decision T1065 A).
- **`amkeyward-mcp` sends an agent token only to the address it was stored for.** The pre-0.24 single token is no
  longer used (`amkeyward-mcp setup <address>` moves it once); `KEYWARD_AGENT_TOKEN` counts only where there is no
  credential store (Linux).
- **Open redirect after sign-in** in the reference shell; account links are built from `Keyward:PublicBaseUrl`, not
  the request host.
- Per-IP limit on the sign-in, registration and reset forms; the lockout message and mail failures no longer reveal
  whether an account exists; disabled or deleted users lose their session; logout and the language switch need an
  antiforgery token.
- Content Security Policy with a per-request nonce, `frame-ancestors 'none'`, `X-Frame-Options`, `nosniff`,
  `Referrer-Policy`, `Permissions-Policy`; forwarded headers only from configured proxies
  (`Keyward:ForwardedHeaders:KnownProxies` / `KnownNetworks`).
- Junk tokens from one address can no longer lock out valid agent or app tokens; refused tokens are audited, never
  with the token itself; a token can no longer be rotated or revoked through another application's route.
- An agent can no longer rename an entry, ask to reveal it and rename it back unnoticed, nor move team entries into
  a personal vault.
- A new KEK file is created with protected access rules and fails closed when it cannot be protected; the escrow
  import narrows access and rejects blobs that are not 32-byte keys; the key-ownership canary is no longer written
  into a database that already holds values of another key; `TotpSettings.ToString()` no longer prints the secret.
- MCP answers show KEYWARD data between ⟦ and ⟧ on one line and mark it as data, so a name cannot forge lines or
  instructions; a revealed value is cleared from the clipboard when the server stops, and a busy clipboard no longer
  uses up the approval.
- A stored login URL is a link only when it is an absolute http(s) address; the CSV export is no longer kept in the
  page; secrets in the edit form are masked and discarded on Cancel; copied secrets are cleared from the clipboard
  after 30 seconds where the browser allows it; error messages no longer show internal details.
- Plaintext buffers are cleared after use.
- **`System.Security.Cryptography.Pkcs` lifted to 10.0.15** (CVE-2026-84008, GHSA-846f-f764-76mx, high, denial of
  service). The package came in through `Microsoft.Data.SqlClient` and MimeKit at 9.0.11 / 10.0.0;
  `Am.Keyward.Infrastructure` now references a patched version directly, so every host gets it.

## [0.38.0-preview] - 2026-11-11

### Changed

- **A reveal request now names the page where it is approved, and its deadline in local time.** `request_reveal`
  and a pending `consume_reveal` answer with the full link to «AI agent tokens» (`KeywardApiDefaults.AgentTokensPath`)
  instead of only the menu name, and give the five-minute deadline in the local time of the computer the MCP server
  runs on, with UTC beside it. Before, the assistant had to guess the address, and a deadline in UTC alone was misread
  by an hour.

## [0.37.0-preview] - 2026-11-09

### Fixed

- **A secret key that is no configuration key now answers 400, not 500.** `GET /keyward/api/v1/secrets/{key}` with
  e.g. an entry name containing spaces («WatchGuard Dimension SVRDIM01 (admin):Username») threw inside the reader and
  reached the host's error page as a server fault, paging its admins. It now returns a problem with `reason`
  `invalid-key` (`KeywardApiDefaults.InvalidKeyReason`).
- **Copying no longer breaks the page when the browser refuses the clipboard.** `navigator.clipboard.writeText`
  fails when the window has lost focus or permission is denied; the eight copy buttons (vault entry, link, TOTP,
  secrets, tokens, scripts, agent tokens) showed the error panel then. They now go through
  `ClipboardInterop.TryCopyToClipboardAsync` and simply show no «copied» check.

## [0.36.0-preview] - 2026-10-19

### Changed

- **A new agent token preselects «See URL and user name»** (decision T251 A), next to «Find entries» and «Create,
  change and move entries». Before, a token issued with the defaults could create entries but not read one back
  (`get_item`, and `update_item` without a version, failed). «Ask for a password» and one-time codes stay a
  deliberate opt-in. `AgentToken.DefaultScopes`.

## [0.35.0-preview] - 2026-10-19

### Changed

- **BREAKING (agent API): a permission the token lacks answers 403 and names it**, instead of 404 «Not found»
  (bug report 2026-10-19, toolbox.bvd.li). A token issued with the page's default permissions («Find entries» and
  «Create, change and move entries», without «See URL and user name») could create entries and find them by name,
  but `get_item`, `update_item` (which reads the version first) and `request_reveal` answered «404: Not found.» for
  every entry — it looked as if the entries were gone. Now `GET /items/{id}`, `PATCH /items/{id}`, `POST
  /items/{id}/move`, `POST /vaults/{id}/items`, `GET /vaults/{id}/tree`, `POST /items/{id}/reveal-requests`, `POST
  /reveal-requests/{id}/consume` and `POST /items/{id}/totp-code` check the token's own permission first and answer
  403 with e.g. «This agent token lacks the permission «See URL and user name» …» and where to add it (agent tokens
  page, Edit; the token stays the same). The check runs before any lookup, so it says nothing about what exists;
  a vault or entry out of reach still answers 404 exactly like a missing one. `amkeyward-mcp` shows the message as
  it is (no update needed). Clients that treated 404 as «no permission» must accept 403.

## [0.34.0-preview] - 2026-10-14

### Added

- **Search across all applications** (owner request 2026-10-14; the vaults page had one, the applications page not): a
  search box above the workspace finds application and environment names and — for software operators — key names,
  rotation notes and app tokens (name or note); values are never searched. A hit opens its application on the right
  tab with the key or token selected. `IProjectService.SearchAsync`, `ApplicationSearchHit`, `ApplicationSearchField`;
  `SecretsPanel.FocusKey` / `TokensPanel.FocusTokenId` (+ `FocusRequest`).

### Changed

- **BREAKING:** `IProjectService` has a new member `SearchAsync`; only a custom implementation must add it.

## [0.33.0-preview] - 2026-10-14

### Changed

- **Vaults: entries above the entry detail, sizes adjustable** (owner request 2026-10-14). The «Items» tab stacks the
  entry list over the selected entry's detail (before: side by side); they share the height 50/50, a handle between
  them changes that, and both scroll inside. The tree pane (vaults, applications, groups) gets a width handle too.
  Both positions are remembered per browser and clamped on every resize, so the second pane never ends up off-screen;
  a double-click restores the default, the arrow keys move a focused handle. On narrow screens (below 860px) the panes
  stack and the page scrolls as one. New component `KeywardSplitter` (+ `KeywardSplitDirection`), `KeywardTabBar.Fill`.
- In fill mode the host must stop its content area from scrolling and turn that off again below 860px (README,
  *Embedding*); without it the panes do not take the full height.

## [0.32.0-preview] - 2026-10-14

### Added

- **Two ways to hand over a freshly issued app token** (decision T39 A): next to the token, a tab area offers
  «Server or service» (the PowerShell that stores it as a machine-wide environment variable, as before) and
  «Scripts on a computer (keyward)» — install, `keyward login <profile> --service …` (the token is asked for hidden
  and deliberately not part of that block), check and use. Before, the server snippet was the only offer, and
  pasting it on a workstation put the token into the shell history.

### Changed

- Operations runbook: KEK rotation says plainly that the re-wrap job is not built yet (step 2); what works today and
  what not.

## [0.31.0-preview] - 2026-10-13

### Added

- **What runs out soon, for agents** (phase 2a, decision T29 A): agent API `GET /expiring?days=30` and MCP tool
  `list_expiring` — rotation dates of application values (overdue ones included), active app-token expiries in the
  reachable applications, and the user's own active agent tokens, soonest first, each with the page where a person
  renews it. Without «Manage applications» only the agent tokens are listed.
- **Rotation dates through the agent API**: `PUT /applications/{id}/secrets/{key}/rotation` and MCP tool
  `set_rotation` set or clear a value's advisory rotation date and its note (what is left out stays), the same
  metadata as on the applications page; the value is never touched. `IAgentApplicationService.ListExpiringAsync` /
  `SetRotationAsync`, `AgentSetRotationRequest`, `AgentExpiringResponse`, `KeywardApiDefaults.AgentTokensPath`,
  `SecretValue.EndOfDay`.

### Changed

- **BREAKING:** `IAgentApplicationService` has two new members (`ListExpiringAsync`, `SetRotationAsync`); only a
  custom implementation must add them.

## [0.30.0-preview] - 2026-10-13

### Added

- **`keyward` — the command line for scripts and tools** (`Am.Keyward.Cli`, a .NET tool; also one self-contained
  program per platform on the GitHub Release, `keyward-<rid>`). It reads secrets through the software-client API
  with an app token per profile, kept in the Windows Credential Manager or the macOS Keychain
  (`AmKeyward:App:<profile>`; `KEYWARD_PROFILE_<NAME>_TOKEN` / `_SERVICE` where there is no store): `login` (checks
  the token, refuses agent tokens), `logout`, `profiles`, `get`, `keys`, `run` (values in one program's environment),
  `headers` (JSON for Claude Code's `headersHelper`), `env`, and stable exit codes (3 no profile, 4 token rejected,
  5 network not allowed, 6 unknown key, 7 no value, 8 unreachable). No local cache. See
  [docs/keyward-cli.md](docs/keyward-cli.md).
- **`keyward import`**: moves a plain-text secrets file into application keys from a mapping file (one regular
  expression per value, must match exactly one line) — the values never pass through an AI agent. Writes through
  the agent API with the stored agent token; keeps existing values unless `--overwrite`; `--dry-run` shows lengths only.
- **PowerShell SecretManagement vault** `Am.Keyward.SecretManagement` (read-only), installed by
  `keyward powershell install`, plus `Get-KeywardSecret` (`-Field username|password|token`, `-AsCredential`) for
  credentials stored as typed keys.
- **Audit every read per app token**: the token flag *Log every read in the audit trail* (`AuditReads`, in the token
  detail) writes an audit entry for each single-key read of the software-client API — meant for the tokens of
  scripts and tools. `SoftwareClientTokenInfo.AuditReads`, `IssueSoftwareClientTokenCommand.AuditReads`,
  `ISoftwareClientTokenService.SetAuditReadsAsync`. Migration `SoftwareClientTokenAuditReads` (column
  `SoftwareClientTokens.AuditReads`, default off).
- The software-client API's 404 for `GET /secrets/{key}` carries a `reason`: `unknown-key` or `no-value`
  (`KeywardApiDefaults.UnknownKeyReason` / `NoValueReason`). `KeywardSecretsClient.LookupAsync(key)` returns a
  `KeywardSecretLookup` that tells these apart from a rejected token (401) and a refused network (403).
- `Am.Keyward.Client`: `IKeywardCredentialStore`, `KeywardCredentialStore` (`AgentTarget`, `AppProfileTarget`,
  `For`), `WindowsCredentialStore`, `MacKeychainStore` and `KeywardTokenInput` — the OS credential stores
  `amkeyward-mcp` used, now shared with `keyward`.

### Changed

- **BREAKING:** `ISoftwareSecretReader` has a new member `ReadOneAsync(…, bool auditRead, …)` returning a
  `SecretReadOutcome` (`Found` / `UnknownKey` / `NoValue`), and `ISoftwareClientTokenService` a new member
  `SetAuditReadsAsync`; only custom implementations of these interfaces must add them.
- `amkeyward-mcp` takes its credential store from `Am.Keyward.Client` (no change in where tokens are stored).
- The GitHub Release job `mcp-binaries` is now `binaries` and attaches `keyward-<rid>` next to `amkeyward-mcp-<rid>`.

## [0.29.0-preview] - 2026-10-12

### Added

- **The software-client API can be limited to networks** (`Keyward:Client:AllowedNetworks`, option
  `KeywardSoftwareClientApiOptions.AllowedNetworks`, comma-separated CIDR list). It is checked in the app-token
  authentication before the token: a caller from elsewhere gets 403 with an empty body, with or without a token — no
  token lookup, no token statistics, no failed-authentication count. Evaluated on `Connection.RemoteIpAddress` after
  `UseForwardedHeaders`. Without the setting the API stays open to every network as before, and a startup warning
  says so. Hosts that filtered the client API themselves (e.g. a `KeywardClientNetworkFilter` in the host) can drop
  that filter and pass the setting to `AddKeywardSoftwareClientApi` instead.
- `KeywardSoftwareClientApiOptions.AllowedNetworksConfigurationKey` / `KeywardAgentApiOptions.AllowedNetworksConfigurationKey`
  (`Keyward:Client:AllowedNetworks` / `Keyward:Agent:AllowedNetworks`); `SoftwareClientNetworkPolicy` and
  `AgentNetworkPolicy.Parse` (never throw; an unusable value yields a policy that refuses everyone), with the shared
  base `KeywardNetworkPolicy`.
- `DpapiKekFile.LoadOrCreate(directory, logger)` and `DpapiKekFile.TryRestrictAccess(directory, out problem)`.
- `IActorScopeSetter.SetSystemActor()` (extension): declares a scope without a user a trusted system caller.
- `DpapiKekEscrow.MinimumPassphraseLength` (20) and `DpapiKekEscrow.TooShort(passphrase)`.

### Changed

- **BREAKING:** the software-operator services (applications, environments, application data, app tokens,
  heartbeat monitoring) refuse a call that has **neither a user nor an explicit system declaration** — a missing user
  is no longer taken as a trusted system call. Code that calls them without a signed-in user (seeding, background
  jobs) must first call `IActorScopeSetter.SetSystemActor()` in its scope. `KeywardMachineSecrets` does this itself
  for its startup overlay (when its scope has no user), so `ardimedia.com.toolbox` and `bvd.li.toolbox` need no
  change. `SoftwareClientTokenService`, `TokenAccessMonitorService` and `KeywardMachineSecrets` take an additional
  constructor dependency (resolved by DI).
- A malformed `Keyward:Agent:AllowedNetworks` no longer stops the host at startup: it is logged as an error and the
  agent API refuses every caller (403) until it is corrected. The same holds for the new client setting.
- From outside the allowed networks the agent API now answers 403 also to a request without an `Authorization`
  header (it was 401).
- A network list that contains a known reverse proxy (`ForwardedHeadersOptions.KnownProxies`) is rejected (agent and
  client API) — every request that proxy forwards from the internet would pass otherwise.
- The network-setting error names the API and setting it belongs to (it used to say «agent API» for any value).

### Security

- **Application data is readable only by software operators**: `ISoftwareSecretService.ListSecretsAsync` and
  `GetSecretAsync` — the latter decrypts every environment — now require a tenant admin, software manager or system
  admin, like every change does. Before, any member of the tenant passed; the UI hid the panel, but any new path
  would have exposed every application secret.
- **The KEK file is readable only by this installation**: `DpapiKekFile.LoadOrCreate` narrows the KEK folder and
  `kek.bin` to SYSTEM, BUILTIN\Administrators and the process identity, with inheritance off, when it creates the key
  and — repairing older installations — every time it loads it. A folder under `%ProgramData%` inherited
  `BUILTIN\Users: Read`, so any local process (a neighbouring app pool) could read the local-machine DPAPI blob and
  unprotect the KEK. Explicit grants to individual accounts (a second installation sharing the KEK under its own
  identity) are kept; grants to groups are removed. Two installations that share one KEK under DIFFERENT identities
  only through the inherited Users rule lose that access — run them under one identity, or grant the second identity
  on the folder explicitly. When the process may not change the rules, the key still loads and a warning is logged.
  No DPAPI entropy is added (it would live where a local process can read it too, and require migrating every file).
- **Escrow passphrases need at least 20 characters**: `--keyward-export-kek` and `DpapiKekEscrow.Wrap` refuse a
  shorter one with a clear message. Importing an older escrow blob is unaffected.
- The software-client API can be restricted to networks (see Added); a leaked app token is then useless from
  elsewhere.

## [0.28.0-preview] - 2026-10-11

### Added

- **Collapsible areas** (decision T87 A): the secondary areas of the KEYWARD pages fold away and remember, per
  browser, whether they were open — AI agent tokens (your tokens, all tokens, how to use, remove again), break-glass
  (new request, pending, history), groups (settings, add member, members), the vault settings tab (manage, share,
  folders, import, export) and an entry's «Move», the statistics tab (requests, IPs, alerts) and «Add environment».
  They start collapsed; a count in the title says when something inside waits — «2 pending» on reveal requests and
  break-glass requests, «3 alert(s)» on access alerts. New component `KeywardArea` (`Title`, `Icon`, `Hint`,
  `Notice` + `NoticeVariant`, `Actions`, `RememberKey`, `InitiallyOpen` — default collapsed —, `OpenAsync()`,
  `Class`), modelled on am.ui's `AmArea` and stored under the same `am-area:` prefix.

### Changed

- The chevron of a collapsible area sits on the LEFT of its title and turns down when open (it used to sit on the
  right). «Issue token» sits in the title line of «Your AI agent tokens» and opens the area with its form.
- Reveal requests appear as an open area (they are there because something waits for a decision); the only area of
  a view (application tokens, monitoring, environments, default environments) stays a plain card.
- The break-glass lists, a group's members and the statistics lists no longer keep their heading pinned while the
  rows scroll: as collapsible areas they take their content's height and the pane (on break-glass: the page)
  scrolls. The vault item list, search results and the environments list keep the pinned heading.
- Internal: the inline styles of the touched pages moved into scoped CSS (`Applications`, `BreakGlass`, `Groups`,
  `StatisticsPanel`, `VaultWorkspace`); the former `details.section` styles and the agent-token section toggles are
  gone.

## [0.27.2-preview] - 2026-10-11

### Changed

- A revealed value (secure note, secret, key) is shown in a read-only text box over the full width — every line
  visible, line breaks kept (recovery codes, key files). It used to be one line that cut the rest off.

## [0.27.1-preview] - 2026-10-07

### Fixed

- **Setting up the MCP server from PowerShell failed at «register»** (`missing required argument 'commandOrUrl'`):
  `claude` is a PowerShell script there, and PowerShell swallowed the `--` of `claude mcp add … -- amkeyward-mcp`.
  «AI agent tokens» and the docs now give `claude mcp add --env Keyward__ServiceUri=… --scope user <name> amkeyward-mcp`,
  which works in PowerShell, cmd and every Unix shell.
- **Updating the MCP server failed while an AI agent was open** («Access … is denied»): each open session keeps its own
  `amkeyward-mcp` running. The install/update and uninstall commands on «AI agent tokens» now end it first and say so.

## [0.27.0-preview] - 2026-10-06

### Added

- **One-time codes (2FA / TOTP) on Login entries** (decisions T15 A, T17 A): a Login can hold its 2FA key — the
  Base32 secret or the `otpauth://totp/…` link — encrypted with the rest of its content and stored normalised
  (`LoginContent.Fields.Totp`; entries without one read as before, no migration). The open entry shows the current
  code with its remaining seconds and a copy button. The key is entered by typing or pasting it, or read from a
  screenshot of the website's QR code (pasted with Ctrl+V into the field, or chosen as an image) — decoded in the
  browser by jsQR 1.4.0 (Apache-2.0, vendored), so the picture never leaves it. Codes are computed by KEYWARD itself
  (`Totp`, RFC 6238 with SHA-1/256/512, 6–8 digits; verified against the RFC test vectors). Import reads the 2FA
  column of Bitwarden (`login_totp`) and 1Password (`otpauth`) exports; the browser-CSV export never carries a key.
- **One-time codes for AI agents** (decision T16 A+B): `create_login` / `update_item` (API: `totp`) store a 2FA key
  write-only; `get_item` reports `hasTotp`. A code comes through a reveal request for the new field `Totp` (approved
  by the person, generated at that moment, copied to the clipboard) or — with the new token permission «Get one-time
  codes» (`AgentScopes.TotpCodes`, off by default) — directly via `POST /items/{id}/totp-code` and the MCP tool
  `get_totp_code`, each code audited (`VaultItemTotp`).

## [0.26.1-preview] - 2026-10-02

### Changed

- **An open entry shows two areas**: «Details» (type, folder, fields) and «Move» (target vault and folder). A login's
  note runs below the password across the full width and wraps — with its line breaks — instead of being cut off.
  The folder line says «(no folder)» instead of «—». The framed-area style is shared with «Sharing» (`ws-area`).

## [0.26.0-preview] - 2026-10-02

### Added

- **Extend an AI agent token and get reminded before it expires** (decision T9 A): «Extend» sets a new validity
  (up to 365 days from today) on the same value, so the computer needs no new setup
  (`IAgentTokenService.ExtendAsync`). The owner is reminded 30, 20 and 10 days ahead and then daily
  (`AgentTokenExpiryNotificationService`, `IKeywardAlertPresenter.NotifyAgentTokenExpiryAsync` — default does
  nothing, the shell sends a branded mail in six languages). Migration `AgentTokenExpiryNotice`.
- **Administrators see every AI agent token of the organisation** (decision T11 A): a collapsible section on
  «AI agent tokens», visible to tenant and system administrators only, lists each token with its owner,
  permissions and expiry, and lets them revoke one (a lost computer, someone who left) — audited under the
  administrator. They cannot edit or issue a token for someone else (`IAgentTokenService.CanAdministerAsync`,
  `ListForTenantAsync`, `RevokeAsAdminAsync`).
- **Remove it again**: a collapsible section «How to remove it again» on «AI agent tokens» lists, filled in with this
  KEYWARD's address, how to unregister the MCP server, delete the stored token, uninstall the program and revoke the
  token. New command `amkeyward-mcp remove <address>` deletes the stored token from the Windows Credential Manager
  (also the pre-0.24 one). A revoked or expired token can be **deleted** from the list (`IAgentTokenService.DeleteAsync`,
  audited; a working token is revoked first).
- **The MCP server on macOS, and without .NET** (decision T10 A): `amkeyward-mcp` keeps the token in the macOS Keychain
  (Security framework, the token never on a command line) and reveals to the macOS clipboard (`pbcopy`, cleared after
  30 seconds unless something else was copied). Each GitHub Release carries the server as one self-contained program
  per platform (win-x64, win-arm64, osx-arm64, osx-x64, linux-x64, each with a SHA-256 file); macOS builds on a macOS
  runner so the program is signed ad hoc. «AI agent tokens» shows the commands for Windows or macOS (a switch), the
  .NET 10 SDK prerequisite (`winget install Microsoft.DotNet.SDK.10` / `brew install --cask dotnet-sdk`) and a link to
  the guide without .NET.
- **The Windows programs are signed** (decision T14 A): the release signs `amkeyward-mcp-win-*.exe` with Azure
  Artifact Signing over OIDC (no secret on the runner) as soon as the repository variable `ARTIFACT_SIGNING_ACCOUNT`
  and the Azure identity exist; until then they ship unsigned. Setup steps are in `release.yml`.
- **A personal vault can be opened to AI agents** (decision T12 B): its owner ticks «Open this vault to AI agent tokens»
  in the vault's settings; then only the owner's tokens can reach it — listed as «Name (personal)», or through «All
  vaults opened to AI agents», which now includes personal vaults. Same rules as a team vault: allowlist or «all», the
  vault's flag (closing it stops every token at once), permissions per token.

### Changed

- **One «Vaults» page for personal and team vaults** (decision T13 A): the tree shows both groups, each vault marked
  by its owner; a new vault is personal or team by a switch; the search covers every vault; sharing, export and the
  agent switch follow the selected vault. Moving between a personal and a team vault works only through «Move to:»
  in the open entry, never by drag and drop. Ownership is unchanged (personal = yours in every organisation, never
  reached by emergency access; team = the organisation's). The former routes `/amkeyward/vaults/personal` and
  `/amkeyward/vaults/team` forward to `/amkeyward/vaults`, keeping `?item=` deep links; `KeywardNav` and the shell's
  home page show one «Vaults» entry.
- **BREAKING:** `IVaultService.SearchItemsAsync` no longer takes `teamVaults` — it searches every vault of the user
  (audited once per audit chain touched). `KeywardRoutes.PersonalVaults` / `TeamVaults` are obsolete; use
  `KeywardRoutes.Vaults`. Hosts linking the two pages (bvd.li.toolbox, ardimedia.com.toolbox) switch to the one route.
- **«Sharing» of a team vault in two areas**: first «Users» (who may read, write or manage), then «AI agent tokens»
  (the switch that opens the vault to them). The rows of its table are aligned again (the name cell was laid out as
  flex, not as a table cell).
- **Issuing and editing happen inside «Your AI agent tokens»**: its head carries the «Issue token» button; while a
  token is issued or edited, the form takes the place of the list (Cancel returns to it). The separate «Issue token»
  section is gone. «All vaults opened to AI agents — also future ones» can now be chosen before any vault is open —
  the token then reaches each vault as soon as it is opened.
- **«AI agent tokens» page reworked for end users**: renamed from «Agent tokens» in all six languages (also the
  vault toggle, reveal mails and MCP messages); full width; three collapsible sections in the order «Your AI agent
  tokens» (open), «How to use» and «Issue token» (closed; «Edit» opens it); plainer texts throughout; the vault
  permissions sit under the vaults they apply to, in the order find → see URL and user name → create/change/move
  → ask for a password; the network field explains its format. A freshly issued token comes into view with one
  copyable PowerShell block (install, store — asks for the token, check, register); setup is described for any
  AI agent, not only Claude Code.
- **`amkeyward-mcp setup` shows that the token arrived**: one `*` per pasted character, then
  «Received amkwa_<prefix>_**** (N characters)» — the secret part is never echoed. The notice of a new token says
  where it is needed («amkeyward-mcp setup» below).

## [0.25.0-preview] - 2026-10-01

### Added

- **Edit an agent token** (decision T7 A): its owner changes name, permissions, vaults, applications and networks on
  «Agent tokens»; the token value and validity stay, so the computer needs no new setup. Audited as an update;
  `IAgentTokenService.UpdateAsync`.
- **«All» on an agent token** (decision T8 A): «all team vaults opened to agents» and «all applications», today's and
  future ones, each off by default. For vaults it only replaces the list — the vault's agent flag and the user's own
  grant still decide. `/token` and `amkeyward-mcp check` report it. Migration `AgentTokenWildcards`.
- **A freshly issued token shows its setup steps right in the notice** — install, store, check (`amkeyward-mcp check`)
  and register, filled in with this KEYWARD's address and copyable.

### Changed

- **«Agent tokens» says where a token applies**: every Claude Code session of the Windows user on that computer, all
  acting as the user with exactly what was ticked; one token per
  computer, revoke it when the computer is lost or passed on.
- **`amkeyward-mcp` handles several KEYWARD installations on one computer** (decision T6 A): `setup <address>`
  stores the token under that address (`AmKeyward:Agent:<host>`), and each installation is its own MCP registration
  with its own `Keyward__ServiceUri`; nothing about any installation is built in. The single pre-0.24 credential is
  still read as a fallback. The «Agent tokens» page shows `setup` with its address and a registration name of its
  own (`amkeyward-<host>`), plus a hint at issue time: one token per computer, Claude Desktop and claude.ai set up
  separately.

## [0.24.0-preview] - 2026-10-01

### Added

- **Generate a strong password** on a Login's password field (add and edit): 20 characters from a cryptographic
  random source, always with upper- and lower-case letters, digits and symbols; no look-alike characters
  (`0 O o 1 l I`) and no symbols that break in shells, URLs, JSON or connection strings. `PasswordGenerator` in
  `Am.Keyward.Core.Support`.
- **The entry link wherever an agent asks for a value** (decision T4 A): a reveal request carries the entry's deep
  link (`AgentRevealStateResponse.ItemLink`, `KeywardRevealRequestLine.ItemPublicId` for host notices), the MCP
  tools hand it to the person («open the entry and copy the value there»), and the pending requests on «Agent
  tokens» link to their entries. Revealing itself is unchanged: approved per request, clipboard only.
- **Agents may move entries and read all non-secret metadata** (decision T5: delete no, move yes, read everything):
  `POST /items/{id}/move` (another folder or reachable vault, Write on both; the link stays), per application
  value the rotation date and note, `GET /applications/{id}/tokens` (app-token metadata, last access, monitoring —
  never a token) and `GET /applications/{id}/statistics`. MCP tools `move_item`, `list_app_tokens`,
  `get_app_statistics`. Reads are audited as the agent.
- **«Agent tokens» explains what a token is for and how to set it up**: a section «How to use an agent token» with
  the typical uses and the four commands (install `amkeyward-mcp`, store the token, check, register in Claude Code)
  already filled in with this KEYWARD's address, each with a copy button; a freshly issued token points to it.

## [0.23.1-preview] - 2026-10-01

### Fixed

- **A lost race on a software secret value no longer stalls the tenant for 30 seconds.** When two writers set the
  same value from the same version, the loser's audit-chain lock stayed on its pooled database connection, so every
  following audited write of that tenant waited for the lock timeout (and failed). EF reports that loss through
  neither «saved» nor «failed», and closing a pooled connection does not end its session; the audit interceptor now
  discards such a connection from the pool, which ends the session and the lock with it, and releases any lock still
  held before EF closes or disposes a connection.

## [0.23.0-preview] - 2026-09-30

### Added

- **Agent tokens can be allowed to manage applications.** New permission «Manage applications»
  (`AgentScopes.ManageApplications`), unticked by default and separate from the vault permissions. It needs a
  user who may manage the software side, and an application allowlist and/or «may create new applications»;
  an application the token creates stays reachable for it. Applications and keys an agent creates remember the
  token (`CreatedByAgentTokenId`). Migration `AgentApplicationManagement`.
- **Agent API: applications for the software-client API.** `GET/POST /applications`, `GET/PATCH/DELETE
  /applications/{id}`, `POST /applications/{id}/environments`, `POST /applications/{id}/secrets` (a placeholder
  «not set», or with a value) and `PUT /applications/{id}/secrets/{key}` (`If-Match` with the value's version, or
  `If-None-Match: *` while it holds none; 428 without, 412 when stale). Keys and applications can be renamed or
  deleted only when the same token created them and they hold nothing a person put there (no value, no issued
  app token). Responses carry only «value set yes/no», the version and the UI link — never a value. Every call
  goes through the services the UI uses (one validator) and is audited as the agent; `GET /token` reports the
  token's own permissions.
- **«Agent tokens» page: section «Applications».** A user who may manage applications can tick «Manage
  applications», pick the applications and allow creating new ones; the token list shows them. Vault permissions
  count only with a vault ticked, so an applications-only token needs no unticking. Texts in all six languages.
- **Link to one application:** `/amkeyward/applications?app={id}&tab=data` (or `tokens`, …) opens it on that tab —
  the link the agent API hands to a person.
- **MCP server: application tools.** `list_applications`, `create_application`, `add_environment`,
  `create_secret_key` (placeholder for a person to fill) and `set_secret_value` (write-only; its description tells
  the assistant never to take the value from the chat unless the user gave it for exactly this purpose). Every
  answer carries the UI link. `amkeyward-mcp check` now also prints the token's permissions and what it reaches.
- `ISoftwareSecretService.StoreAsync` returns the stored version and takes an optional `SecretValuePrecondition`
  (optimistic concurrency on `SecretValue.CurrentVersionId`).

### Security

- **Agent tokens stay write-only for applications.** No application endpoint returns a value — not even a masked
  part; app tokens have no agent endpoint at all; anything out of the token's reach answers 404 like a missing
  resource; rename/delete is limited to the token's own empty placeholders; every call is audited as the agent and
  keeps the rate limit, the failed-authentication throttle and the network restriction. Threat notes in
  `SECURITY.md`.

### Fixed

- **Checkboxes no longer stretch across the row.** A host that widens every `<input>` (as the reference shell
  and the BVD toolbox do) pushed the label of «Open this vault to AI agent tokens» and of the agent-token
  vault/permission choices to the far right. The UI now keeps checkboxes and radios at their natural size in any
  host, and the vault's agent toggle shows its explanation beside the checkbox.

## [0.22.0-preview] - 2026-09-26

### Added

- **The agent API can be limited to networks.** `KeywardAgentApiOptions.AllowedNetworks` (CIDR list, e.g.
  `10.1.0.0/23`): callers from elsewhere get 403 before any token is looked up, and the attempt does not count
  against the failed-authentication throttle. Behind a reverse proxy every internet request carries the proxy
  address, so that address must stay outside the list — documented in `docs/agent-api.md`.

## [0.21.0-preview] - 2026-09-26

### Added

- **MCP server `Am.Keyward.Mcp`** (.NET tool `amkeyward-mcp`, MCP over stdio, `ModelContextProtocol` 2.2.0) so an
  assistant such as Claude Code can use an agent token: `list_vaults`, `list_items`, `search`, `get_item`,
  `create_login`, `create_item`, `update_item`, `request_reveal`, `consume_reveal`. No tool answer ever contains a
  secret value; an approved reveal goes to the Windows clipboard only — kept out of clipboard history and cloud
  sync, cleared after 30 seconds unless something else was copied meanwhile. `amkeyward-mcp setup` stores the token
  in the Windows Credential Manager (`AmKeyward:Agent`; fallback `KEYWARD_AGENT_TOKEN`), `amkeyward-mcp check`
  verifies it; the address comes from `Keyward__ServiceUri`. Packaged as a `DotnetTool` + `McpServer` package.
- **`docs/agent-api.md`**: the agent API, its security model and the MCP setup; README section.

## [0.20.0-preview] - 2026-09-26

### Added

- **Reveal with human approval.** An agent token with the reveal scope can ask to see one secret field — a
  Login password or note, or another type value — with a reason:
  - `POST /items/{id}/reveal-requests` creates a pending request (202) and notifies the token user at once
    (`IKeywardAlertPresenter.NotifyRevealRequestAsync`; the reference shell mails it with a button to the page).
  - The user approves or rejects it on «Agent tokens», which lists pending requests and refreshes itself every
    5 seconds. Only the user the token acts for can decide; an undecided request expires after 5 minutes.
  - `POST /reveal-requests/{id}/consume` hands an approved value out **once**, within 60 seconds, with
    `Cache-Control: no-store`; any further call, a rejected or an expired request answers 409.
    `GET /reveal-requests/{id}` reports the status only.

  The item must still be within the token reach when the value is fetched, not only when it was requested.
  Every step is audited with its actor: requested (agent, with the reason), approved/rejected (the person),
  revealed (agent). The reason is the agent own text: stored and shown as plain text, HTML-encoded in mails.
  Requests are tenant data under row-level security; a row version makes every transition single-winner.
  The reveal permission is now offered when issuing a token. Requires the `RevealRequests` migration.
- **`IKeywardAlertPresenter.NotifyRevealRequestAsync`** has a default that delivers nothing, so existing hosts
  keep compiling; implement it so users hear about requests in time.

## [0.19.0-preview] - 2026-09-26

### Added

- **Agent API write endpoints.** With the write scope, an agent token now:
  - `POST /vaults/{id}/items` — creates an item: a Login from url, username, password and note, any other type
    from its value. Answers 201 with the id, the deep link and the version (also the ETag); the value is never
    echoed.
  - `PATCH /items/{id}` — changes an item: a Login field by field (the fields not sent stay as they are), any
    other type by its whole value, the name of either. Requires `If-Match` with the version it last read
    (428 without); a change made in between — also by a concurrent writer — is refused with 412 instead of being
    overwritten.

  Wrong shapes (a value for a Login, a Login field for another type, a folder of another vault, an unknown type,
  a field over 32 768 characters) answer 400; anything outside the token's reach answers 404. Both writes are
  audited as the agent. New `IVaultService.PatchItemAsync` / `GetItemReferenceAsync` and
  `VaultItemVersionConflictException`; contracts `AgentCreateItemRequest`, `AgentUpdateItemRequest`,
  `AgentItemWrittenResponse`.

### Changed

- **An item version cannot be overwritten by a concurrent writer.** `VaultItem.CurrentVersionId` is now the
  optimistic-concurrency token, so of two changes started from the same version exactly one wins — in the UI too.
  Requires the (model-only) `VaultItemVersionConcurrency` migration.

### Fixed

- **The import drop zone follows the Keyward theme.** Its border, text, hover and focus colours used variables
  Keyward does not define (`--border`, `--muted-text`, `--primary`), so they only worked in a host that happened
  to define them and otherwise fell back to the text colour with no hover/focus highlight — in dark mode too.
  They now use Keyward's own `--kw-*` tokens.

### Changed

- **Dependencies refreshed.** Microsoft.* 10.0.10 → 10.0.12 (ASP.NET Core, EF Core, Extensions), MailKit
  4.17.0 → 4.18.0, MSTest 4.3.3 → 4.4.1. The test project drops three explicit references the framework already
  provides (the NU1510 warnings); the solution now builds without warnings.
- **The reference shell is started by the test suite.** A new test boots `Am.Keyward.Ui.Blazor.App` through
  `WebApplicationFactory` against the test database (never the developer's; the test checks) and sends requests
  through its full pipeline, so a shell that cannot start — as in 0.17.0-preview — fails the build instead of a
  deployment. Verified by re-introducing that bug: the test fails.

### Added

- **Agent API read endpoints.** Under `/keyward/api/v1/agent`, an agent token now reads:
  - `GET /vaults` — the vaults it may reach (the user's team vaults, narrowed to its allowlist and the agent
    flag),
  - `GET /vaults/{id}/tree` — folders and item names/types,
  - `GET /search?q=` — items by name across those vaults (at least 2 characters, at most 100 hits),
  - `GET /items/{id}` — one item without its secret: name, type, folder, deep link, version (also the ETag) and,
    for a Login, url and username; password, note and every other type's value never leave the server.

  Everything outside the token's reach answers 404, exactly like a missing item. Search reads cleartext names
  only and writes no audit entry; reading a Login's url/username decrypts it and is audited
  (`VaultItemMetadata`) as the agent. New `IVaultService.SearchItemNamesAsync` / `GetItemMetadataAsync`; wire
  shapes in `Am.Keyward.Contracts` (`AgentVaultResponse`, `AgentVaultTreeResponse`, `AgentItemResponse`, …);
  `KeywardApiDefaults.EntryLinkPath` is the one definition of the deep-link path.

## [0.18.0-preview] - 2026-09-26

### Fixed

- **The reference app starts again.** Since 0.17.0-preview its user-admin endpoints (disable, enable, delete)
  took `IKeywardIdentityBinder` as a parameter; minimal APIs treat any parameter type with a `BindAsync` method
  as a custom binder, so the host refused to start. The parameter is now marked `[FromServices]`. The published
  packages were not affected — only the reference shell in this repository.

### Added

- **Agent tokens (foundation, not yet in the UI).** A user can issue a token for an AI assistant that acts
  **as that user** on an explicit list of tenant vaults, narrowed by scopes (list, read, write, reveal) and
  optionally by network (CIDR). Tokens always expire (90 days by default, at most 365), can be rotated and
  revoked, and are refused on every request once the user is disabled or no longer a tenant member — disabling
  a user also revokes their agent tokens for good. A vault is reachable only after someone with Manage opens it
  to agents (`IVaultService.SetAgentAccessAsync`); personal vaults never can be. Access is decided per request
  (`IAgentVaultAccess`): closing the vault, dropping it from the allowlist, revoking the user's grant or the
  token takes effect on the next call. Hosts register `AddKeywardAgentApi()` and map `MapKeywardAgentApi()`
  (`GET /keyward/api/v1/agent/ping` for now); requests are audited as the agent with its token. The token page
  and the vault endpoints follow. Requires the `AgentTokens` migration.
- **«Agent tokens» page and the vault switch.** Under the vaults in the navigation, a user issues agent tokens
  for themselves — name, vaults (only those open to agents), permissions (list, read URL/user name, write),
  validity in days and optional networks — sees the new value once with a copy button, and rotates or revokes
  their tokens. In a team vault's «Share» section, someone with Manage opens or closes the vault to agent
  tokens. The reveal permission appears once the approval flow exists. `VaultSummary` carries
  `AgentAccessAllowed`.

## [0.17.0-preview] - 2026-09-26

### Added

- **Keyward knows when a user is disabled.** A user record now carries a disabled state. The host sets it
  through `IKeywardIdentityBinder.DisableAsync` / `EnableAsync` from its own disable, enable and delete
  actions (the reference app does), and at sign-in a binding that grants nothing disables the user while one
  that grants something enables them again. A disabled user counts as a member of no tenant — system admins
  included — so the management API refuses them even with a still-valid session. Requires the
  `AppUserDisabledAt` migration.

### Changed

- **BREAKING (implementers only):** `IKeywardIdentityBinder` gains `DisableAsync` and `EnableAsync`. Hosts
  that only call the binder need no change; a host with its own implementation of the interface must add them.

### Security

- **Removing every Keyward role from a user now takes effect in Keyward.** `KeywardClaimsBinding.ApplyAsync`
  used to skip Keyward entirely when the host granted nothing, so the user's tenant membership stayed in
  place. It now disables the user's Keyward record.

## [0.16.0-preview] - 2026-09-25

### Added

- **Audit entries record who acted and how.** Every new audit entry carries the actor kind — a signed-in user,
  a software client (with its token), a system operation, and later an agent — plus an optional reason text.
  A software client's reads, previously recorded without any actor, now show the client and its token. New
  audit actions `Reveal`, `RevealRequested`, `RevealApproved` and `RevealRejected` prepare the agent reveal
  flow. Hosts get `ICurrentActor` / `IActorScopeSetter` for their own token handlers.

### Changed

- **The audit hash chain is versioned.** New entries are sealed with hash version 2, which also covers the
  actor kind, token and reason; free text is length-prefixed so no reason can collide with another. Every
  existing entry stays version 1 and verifies exactly as before, so existing chains remain intact across the
  upgrade. Requires the `AuditActorKind` migration.
- **Single-key client reads no longer write an audit entry.** A deployed app reading one secret was recorded
  once in the read statistics and once more in the audit chain, and every such entry waited on the tenant's
  audit lock together with every change made in the UI. Single reads are now evidenced by the read statistics
  (per secret, environment and day) only; a bulk load (`GET /secrets`) still writes one audit entry per load,
  attributed to the client and its token. Both reads load only the token's environment, untracked.
- **BREAKING:** `ISoftwareSecretReader.ReadAsync` and `ReadAllAsync` no longer take an `actorUserId`; the
  acting client comes from `ICurrentActor`. Only callers of the reader interface itself are affected (the
  client API and the KEYWARD tests); hosts that use `MapKeywardClientApi` need no change.

## [0.15.0-preview] - 2026-09-25

### Fixed

- **An item can no longer be placed into another vault's folder.** Creating or editing an item accepted any
  folder id; one from a different vault made the item disappear from its own vault's tree. The folder must now
  belong to the item's vault, as it already had to when moving items and folders.
- **The audit chain lock is released when sealing fails.** If reading the chain head failed after the
  per-tenant lock was taken, the lock stayed held on the connection and every further audited change in that
  tenant waited on it. The lock is now released on any failure, waits at most 30 seconds for another writer,
  and a lock that could not be acquired fails the save instead of being treated as held.

### Security

- **The management REST API enforces the software-operator role.** Its endpoints passed no acting user to the
  services, and the services took a missing user to mean a trusted system call, so any tenant member could
  issue, rotate and revoke client tokens and overwrite secrets over HTTP — actions the UI reserves for tenant
  admins and software managers. The endpoints now pass the signed-in user, and the services fall back to the
  signed-in user whenever no actor is given; only a call with no user at all (seeding, background jobs) is
  treated as a system call.
- **Guessed client tokens are throttled per IP.** Every failed token authentication counts against the
  caller's IP (default 20 per 5 minutes, `KeywardSoftwareClientApiOptions.FailedAuthenticationLimit` /
  `FailedAuthenticationWindow`); once used up, that IP is refused without a token lookup until the window
  resets. The per-token rate limiter could not do this, since each guessed token was its own partition.
  Hosts should call `app.UseRateLimiter()` before `app.UseAuthentication()` so over-limit requests are
  rejected before the token lookup; the reference host now does.
- **A vault can only be shared with members of its tenant.** Sharing with a user accepted any user id, so a
  grant could be given to a user of another tenant. It now requires tenant membership, like sharing with a
  group already did.

## [0.14.3-preview] - 2026-09-05

### Changed

- **The per-environment note is visible in the environment row.** Every secret value has carried a
  free-text note per environment since the rotation feature, but it lived behind the «Rotation» column's
  editor — a column that scrolls out of view on a narrow panel, so the note was effectively invisible.
  The environment cell now shows the note itself (or «Notiz hinzufügen …»); a click opens the editor
  below the row as before. The field is no longer worded as a rotation-only note («Notiz zu dieser
  Umgebung»): where the value comes from, who owns it, how a new one is obtained. The table's minimum
  width shrinks from 68rem to 58rem so the four working columns fit a 1440px window.

### Fixed

- **The secrets panel builds without a nullable warning.** The copy button passed `env.Value` into
  `CopyAsync(string, string)` from inside its own `@if (env.HasValue)` branch, but `HasValue` tells the
  compiler nothing about `Value` — an empty string now stands in for the case that branch already rules out.

## [0.14.2-preview] - 2026-08-25

### Fixed

- **One undecryptable secret no longer empties the whole startup overlay.** `KeywardMachineSecrets.ReadAllAsync`
  caught around the entire read loop, so the FIRST value this installation could not open ended the loop and
  every key listed after it silently never reached configuration — which ones those were came down to listing
  order. The app then started half-configured behind a single warning line. Failure is now isolated per secret:
  the unreadable entry is logged **by name** and skipped, and every other secret still applies. This is the
  everyday shape of a production database copied onto a dev or test machine, where the local key ring opens
  some entries and not others.


### Changed

- **The pre-1.0 caveat is now a warning about assurance, not an instruction not to use the project.** The
  README banner, the threat model's "out of scope" entry and SECURITY.md all said *do not store real secrets
  yet* — which reads as "this is not finished", when the actual fact is narrower and more useful: the code is
  usable, and what is missing is an **independent** audit of the envelope crypto, the tenant isolation and the
  audit hash chain. All three now say that plainly: you can run it with real secrets, the assurance behind
  every mitigation is this project's own testing, and that is a limit to weigh against the value of what you
  store. The published `0.1.0-preview` notes keep their original wording — release notes are history and must
  keep matching what was published.

## [0.14.1-preview] - 2026-08-17

### Changed

- **The last places that framed the least-privilege runtime login as what makes tenant isolation work are
  corrected** — the README threat model, the docs index and the operations runbook. Row-level security holds
  against whatever login the runtime uses; the login withholds the right to *disable* the policy. The runbook
  also names where that login's password belongs: per installation, in a site-local secrets file, and **not** in
  a machine-wide environment variable with a generic name — every application on the box inherits one of those,
  which is how an embedding host came to write into a neighbour's Keyward database.

### Fixed

- **The provisioning page reported a deliberate posture as an open point.** Integrated Security outside
  Development was a Warning that told the operator to switch to the dedicated least-privilege login — on the
  premise, corrected in 0.14.0, that only such a login makes row-level security bite. It does not: the policy's
  filter predicates apply to every principal, `db_owner` included. The row now states which connection is in
  use as a fact and no longer counts toward "n of 6 points still open", because a status page that lists a
  documented choice as a to-do is a page that stops being read. The stale "the ONE prerequisite that comes by
  hand … without it Keyward will not start" wording went with it — a host may fall back to its own connection.
- **A signed-in visitor with no Keyward profile saw a permanent loading placeholder.** Every feature page
  resolves the current user first and returned early without one, leaving the spinner up for good — which reads
  as "slow", not as "not provisioned". Applications, Groups, DefaultEnvironments and the vault workspace now
  render the new `KeywardNoAccount` notice: the profile is created at sign-in, so signing out and in again is
  the fix, and if it isn't, the environment is not fully set up. Found the hard way — in a production incident
  this cost an hour of looking in the wrong place while the actual cause (no tenant in the store that instance
  had been pointed at, so the sign-in binding never created a profile) was one sentence away from obvious.

## [0.14.0-preview] - 2026-08-16

### Added

- **A key-ownership check at startup — the database now proves which KEK owns it.** One row per database
  (`amkeyward.KekCanary`) holds a known plaintext wrapped under the key of whichever installation created it;
  every later start unwraps it and compares. That answers the question directly, where every previous signal
  was a stand-in: the stored `KekId` named the key's *format*, and comparing machine names or key paths tests
  a recipe rather than the fact — a key file silently regenerated at the very same path on the very same
  machine (a rebuilt server, a wiped ProgramData, a deleted file) satisfies every such rule and still opens
  nothing. Caught now, at startup, instead of at the first read as a bare `CryptographicException`: a second
  installation writing the same database under a different key, a regenerated key, and a database restored
  without its key store. On a confirmed conflict the crypto path refuses to encrypt or decrypt, because
  continuing to write is the one action that makes the split grow; `Keyward:KeyIntegrity:OnConflict=Warn`
  overrides that for a deliberate migration window. A database that is merely unreachable at startup leaves
  the verdict unknown and blocks nothing — that is an availability problem, not a key-custody one.
- **An installation registry, so a key conflict comes with names.** Every installation records itself in
  `amkeyward.Installations` on each start — machine, environment, application, key id, key location, the last
  migration it applied — and reads the others. The canary answers *does my key own this data*; this answers
  *who else is here*, which is the difference between "something is wrong" and "the preview install on
  svrwww05 runs under key `9f8e7d6c`". It also flags two other things worth knowing about a shared database:
  installations on one machine holding the same key at **different locations** (it works until one of them is
  rotated), and installations on **different schema versions** (which deployment migrated the shared
  database). Purely diagnostic — a row that has not been seen for 30 days ages out of the comparison, and a
  registry that cannot be written never affects the verdict. A host may publish its key directory via
  `Keyward:KeyIntegrity:KeyCustodyLocation`, and read the list through `KeywardInstallationRegistry` to show
  it on its own status page.

- **A rotation date and a note per secret value.** Every (application, key, environment) triple can now carry
  a date by which its value should be replaced, plus a free-text note describing how a new one is obtained
  (which portal, which command, whom to ask). Both are editable in the «Daten» tab, in a panel that opens
  under the environment's row; the row itself shows a quiet chip that turns amber inside the notice window
  and red once overdue. The date is **advisory on purpose**: unlike an app token's expiry it never blocks a
  read, because a forgotten rotation must not take a deployed application down. Setting a new value, or
  moving the date, restarts the notice schedule. Both fields can be set for an environment that holds no
  value yet — which is exactly when "this is where you get it" is worth writing down.
- **Advance notices for those dates**, on the same schedule as app tokens (30/20/10 days ahead, then daily
  from 9 days). `SecretExpiryNotificationService` ships with `AddKeyward`, so an embedded AM KEYWARD gets
  them too; the note travels into the message, because that is the moment somebody needs it. The standalone
  shell renders a branded mail, and the reference embedding host raises its own notification event.
- **The list pane collapses to an icon rail.** The applications / vaults / groups list has a toggle in its
  header; collapsed it keeps the icons (so the selection can still be changed) and gives the width back to
  the detail pane. The choice is remembered in the browser, so it survives a reload, and it applies to every
  page that has such a pane.
- **The standalone shell's sidebar collapses the same way** — a toggle in the brand row turns it into an
  icon rail (every section keeps its icon and a tooltip), remembered in the browser. Its own preference,
  separate from the list pane's: wanting the shell narrow and the list wide is a perfectly normal
  combination. On phones, where the sidebar is already a full-width strip, the toggle is hidden.

### Changed

- **A KEK id now identifies the key, not just its format** (`dpapi-file:v1:a1b2c3d4`). It was the constant
  `dpapi-file:v1`, so `IKekProvider.CanResolve` answered "yes" to a foreign key of the same format — which
  meant `DbKekIntegrityVerifier`, whose whole job is to find envelopes the current provider cannot open,
  could never detect the most likely mismatch, and the failure surfaced later as an unexplained
  authentication-tag error. The fingerprint is the same non-secret value the escrow already prints, so what
  an operator wrote down at export now appears in the database. Ids written before this carry the bare
  format and stay resolvable — refusing them would declare every existing row unreadable on the day the
  package is updated; the canary above is what closes that gap. `DpapiKekFile.KekId` is accordingly now
  `DpapiKekFile.FormatId`, since it never identified a key.

- **The selected application is named above its tab bar, inside the same frame.** Title and tabs now read as
  one unit instead of the title floating in the page; the duplicate heading inside the «Applikation» tab is
  gone. The vault workspace shows the vault (and folder) the same way.
- **The list pane is wider** — 300 px instead of 250 px, so longer application names stop being truncated.
- **BREAKING:** `IKeywardAlertPresenter` gained `NotifySecretExpiryAsync`. A host that implements the port
  must add it (see `BrandedMailAlertPresenter` for a mail implementation). Chosen over a silently-defaulting
  member on purpose: a default returning 0 would let a host swallow the notices without noticing.
- **BREAKING:** `TokenExpiryNoticePolicy` is now `ExpiryNoticePolicy` — the same schedule drives both app
  tokens and secret values, so the name no longer says "token".
- **BREAKING:** `AppUser.NotifyTokenExpiry` / `SetTokenExpiryNotification` are now `NotifyExpiry` /
  `SetExpiryNotification`, and the column is renamed in place: the one opt-in covers app tokens **and**
  secret values, and existing choices are preserved by the rename.
- **Every UI string exists in all six languages again.** The Spanish, French, Italian and Portuguese
  resources had fallen 63 keys behind (the whole provisioning-report block, which therefore rendered in
  English); they are complete and placeholder-checked against the base resource.
- **The two-login setup is documented as optional hardening, not a prerequisite — the claim behind it was
  wrong.** `docs/database-logins.md`, `README.md` and `SECURITY.md` stated that `db_owner` and `sysadmin`
  bypass row-level security, and derived from that a hard requirement for a separate least-privilege runtime
  login. SQL Server does the opposite: a security policy's filter predicates apply to every principal —
  `dbo`, the table owner, `db_owner`, `sysadmin` — unless the predicate function exempts them, and AM
  KEYWARD's predicates do not. Tenant and personal-vault isolation therefore hold on a privileged connection
  as well. The docs now say precisely what the split *does* buy (the runtime cannot disable or drop the
  policy, and cannot change the schema) and when that is worth its operational cost — relevant above all for
  hosts that **embed** AM KEYWARD in their own database, where the split otherwise adds a password to create,
  deploy, rotate and recover for that one property.

### Fixed

- **A seconds-long database outage failed the operation instead of being ridden out.** `KeywardDbContext`
  was registered without `EnableRetryOnFailure`, so EF used the non-retrying `SqlServerExecutionStrategy`:
  a transport-level blip during a SQL host's nightly maintenance window (observed 2026-08-13 04:58,
  "Physical connection is not usable") propagated straight out of the context. The registration now enables
  retries (6 attempts, 30 s cap). Consequently the two places that open their own transaction — the identity
  binder's find-or-create user and the app's just-in-time claims-factory user — run inside
  `CreateExecutionStrategy().ExecuteAsync(...)` and clear the change tracker per attempt, because a retrying
  strategy refuses a transaction it did not open and a reused context would otherwise insert the failed
  attempt's row a second time.

## [0.13.2-preview] - 2026-08-13

### Fixed

- **The provisioning report was unreadable on a dark host.** Its stylesheet fell back to light-mode literals
  (`#111` text, `#e5e7eb` borders) whenever the `--kw-*` tokens were undefined — and they always are here: the
  tokens live on `.keyward-ui`, which is scoped CSS of the `KeywardUi` component, while this report renders
  **outside** that shell by design (it must work where none of the Keyward UI is wired). On a dark host the
  result was near-black text on a near-black surface. The stylesheet now takes no colour from anywhere: it
  inherits the host's text colour and derives every surface, border and muted tone from `currentColor`, so it
  is correct in light and dark by construction. Status hues remain, but only as a low-alpha tint on
  backgrounds/borders and on the icons — never as body text, which is precisely what stopped being readable
  when the theme flipped.
- **Two banner icons silently rendered nothing.** `KeywardIcon` had no `alert` and no `info` path, so the
  report asked for icons that did not exist. Both are added, and each check row now carries its state icon
  again — the border tint alone was too quiet, and unusable for a colour-blind reader.

## [0.13.1-preview] - 2026-08-13

### Fixed

- **The provisioning report crashed in exactly the environment it exists for.** `_Imports.razor` injected
  `KeywardUiOptions` package-wide, so EVERY component required it — including
  `KeywardProvisioningReport`, which is designed to render in a host that never called `AddKeywardUi`
  (Keyward switched off). Opening the host's status page there failed with *"Cannot provide a value for
  property 'KeywardOptions'"*: the page meant to explain a dormant installation was the one thing that did
  not work while it was dormant. The package-wide inject is gone; the nine components that actually use the
  options now inject them themselves. A regression test asserts that every `[Inject]` on the report resolves
  from a container holding only `AddKeywardProvisioningStatus` — Blazor injects at RENDER time, so this class
  of defect never shows up as a build error.

## [0.13.0-preview] - 2026-08-13

### Added

- **Provisioning diagnostics are now part of the package.** Both embedding hosts had grown their own copy of
  the same ~600 lines — "is Keyward actually set up in THIS environment, and if not, what exactly is
  missing?". It now ships here:
  - `KeywardProvisioningStatusService` (`Am.Keyward.Infrastructure`, behind the `IKeywardProvisioningStatus`
    port in Core) runs the six checks — feature switch, key file, connection string, database reachable,
    schema migrated, tenant seeded — reading configuration and SQL **directly**. That is deliberate: it must
    work in an environment where `AddKeyward` was never called, because explaining a dormant install is
    exactly its job. It never surfaces a secret: a connection string is reduced to server / database / login.
  - It carries **no prose**. A check reports an id and an outcome, and
    `KeywardProvisioningReport` (`Am.Keyward.Ui.Blazor`) turns those into sentences in the viewer's language
    — banner, numbered check list, requirement, location, fix hint. English and German ship; other languages
    fall back to English until translated.
  - `KeywardProvisioningStartupCheck` logs the remaining gaps once, shortly after boot and off the boot path,
    so a half-configured environment shows up in the operator's log without anyone opening a page.
  - `AddKeywardProvisioningStatus(environment, configure, addStartupCheck)` registers it. The host supplies
    only what is genuinely its own: its master switch, its tenant, its key directory, its connection-string
    key and its per-environment policy.
  - The **host prose stays with the host**: `KeywardProvisioningReport` takes `RecoverySection` and
    `ActivationGuide` fragments, because how an installation is backed up and how ITS environments are
    provisioned differ per deployment and must not be frozen into a shared library.
- **`KeywardMachineSecrets`** (`Am.Keyward.Infrastructure`) — the in-process reader a host uses for its OWN
  machine credentials, Keyward-first with configuration fallback. The counterpart to `Am.Keyward.Client` for
  an embedding host: no token, no HTTP hop. Register with `AddKeywardMachineSecrets(applicationName)`.

## [0.12.0-preview] - 2026-08-13

### Added

- **Packaged hosting glue for a single-organization host.** Embedding Keyward in an application whose users
  all belong to ONE fixed tenant required about 400 lines of hand-written host code, and two of our hosts had
  written the same thing twice. Those pieces now ship with the libraries:
  - `AddKeywardSingleTenant(tenantId)` / `UseKeywardSingleTenant(tenantId)` (`Am.Keyward.AspNetCore`) —
    registers the fixed-tenant `IKeywardWorkspaceContext` and pins the tenant scope on BOTH paths (the Blazor
    circuit and the HTTP/SSR request). Getting only one of the two is the classic cause of "Tenant scope
    mismatch" on a prerendering page.
  - `IKeywardIdentityBinder` (`Am.Keyward.Core`, implemented in `Am.Keyward.Infrastructure`, registered by
    `AddKeyward`) — just-in-time `AppUser` creation keyed by the host's own user id, app-lock serialized, with
    flag and tenant-membership reconciliation (including REMOVING a membership when the host withdrew vault
    access). A host now only translates its own access model into a `KeywardIdentityBinding`
    (`IsSystemAdmin` / `IsSoftwareManager` / `IsTenantMember`).
  - `KeywardClaimsBinding.ApplyAsync(...)` (`Am.Keyward.AspNetCore`) — runs the binder from a
    `UserClaimsPrincipalFactory`, stamps `KeywardClaims`, and treats a Keyward outage as non-fatal, because
    throwing on the authentication path would break every page of the HOST for every user.
  - `KeywardSingleTenantSeeder.EnsureSeededAsync(...)` (`Am.Keyward.Infrastructure`) — the insert-only startup
    seed of the fixed tenant and, optionally, the host's own machine-secrets application with the default
    environment set.
  - `DpapiKekFile` / `DpapiKekEscrow` (`Am.Keyward.Infrastructure`) — the recommended Windows key custody:
    a DPAPI-protected KEK file outside the database, plus the `--keyward-export-kek` /
    `--keyward-import-kek` console commands that lift the key out of its machine binding under a passphrase
    (PBKDF2-SHA256 → AES-256-GCM). The helper takes the directory from the host and hardcodes no path.

### Changed

- **BREAKING:** `IKeywardWorkspaceContext` moved from `Am.Keyward.Ui.Blazor` to
  `Am.Keyward.Core.Abstractions`. It is a host-integration contract, like `ICurrentTenant` /
  `ITenantScopeSetter` next to which it now lives, and hosting glue must be able to see it without depending
  on the UI package. Hosts that implement it change one `using`; single-organization hosts should drop their
  implementation entirely and call `AddKeywardSingleTenant` instead. `Am.Keyward.Ui.Blazor` still consumes it,
  so the UI pages are unaffected.
- The reference shell now uses the packaged glue itself (`DemoWorkspaceContext` and
  `DemoTenantCircuitHandler` are gone), so the embedding path in `README.md` and the shell no longer diverge.

## [0.11.4-preview] - 2026-08-08

### Added

- **Monitoring rows show how much time remains — or how long a token is overdue.** Next to "next deadline"
  the remaining time appears as a compact duration ("in 2 h 10 min"); a token that is down (or past its
  deadline) shows how long it has been overdue ("overdue by 45 min"). The durations refresh once a minute.

### Changed

- **Timestamps now display in the viewer's local time zone instead of raw UTC.** Every timestamp the UI
  shows (token last access, created/expires, secret last read, monitoring deadlines, statistics, alerts,
  break-glass validity) was rendered as UTC with a trailing `Z`. The browser's time zone is now detected
  once per circuit (IANA id via JS interop, DST-correct, with a fixed-offset fallback) and all timestamps
  are converted at the UI edge — storage stays UTC. The underlying UTC instant remains visible as a
  tooltip. The monitoring snooze ("pause until") input is likewise entered in local time now, and its
  label drops the "(UTC)" hint. Embedding hosts get this automatically via `AddKeywardUi` — no wiring.
- **The monitoring time zone is now the installation's time zone, and background output follows it.**
  `Keyward:Monitoring:TimeZone` no longer governs only the watch windows: alert/expiry notification
  mails render their timestamps in that zone (with the UTC offset appended instead of the former
  "UTC" label), and the statistics daily counters are bucketed by its calendar days instead of UTC
  days — so a "day" in the chart is a day as the operators experience it. When no zone is configured,
  the fallback is now the **server's local time zone** instead of UTC (this also applies to the watch
  windows). Existing daily rows keep their UTC-day keys; only new counts use the new boundary.

## [0.11.3-preview] - 2026-08-08

### Changed

- **The vault CSV import gets a real drop zone instead of the browser's file button.** A bare `<InputFile>`
  renders the browser's own «Choose File / No file chosen» — in the browser's language, unstyleable, and
  with no hint that a file can be dropped. The input is now stretched transparently across a labelled zone,
  so a click AND a drop both hit it natively, with no JavaScript; it stays a real, focusable form control
  (transparent, never `display:none`), so its accessibility semantics are unchanged. The label is localized
  (`Vault.Import.Drop`, all six languages) and the zone uses Keyward's own tokens.
  Deliberately Keyward's OWN control rather than the shared `AmFileDrop` from am.ui: this package ships to
  nuget.org, and an am-private UI dependency would make it unrestorable for anyone outside.

### Fixed

- **An embedded Keyward now delivers its alerts instead of discarding them.** Heartbeat monitoring and the
  access-pattern rules ship with `AddKeyward`, but everything that turned a recorded alert into a
  notification — the poller, the mail port `IAccountEmailSender`, the branded content type and the two
  sender implementations — lived in the standalone shell `Am.Keyward.Ui.Blazor.App`. A host that embeds
  Keyward therefore detected an outage, wrote the alert row, flipped the monitor to `Down` in the UI, and
  then dropped the alarm without a trace: no mail, no message, and nothing in the log beyond the state
  change. A dead man's switch that cannot reach anyone is worse than none, because it looks healthy.

  Found in `bvd.li.toolbox`: a scheduled job stopped running, the monitor went `Down` after its 26-hour
  window exactly as designed, and the administrator was never told.

  The poller now ships with detection as `TokenAccessAlertNotificationService` in
  `Am.Keyward.Infrastructure`, and rendering plus transport sit behind the new `IKeywardAlertPresenter`
  port in `Am.Keyward.Core`. The split follows the layering: recipients, display names and the dedupe mark
  are database work, while resolving which mailbox belongs to a user needs the host's identity, which the
  infrastructure layer neither has nor should acquire. `IAccountEmailSender` and `BrandedEmailContent` moved
  to `Am.Keyward.Ui.Blazor`, next to `IKeywardNotifier`, which follows the same port-plus-host-override
  idiom. The standalone shell keeps its behaviour through `BrandedMailAlertPresenter`.

  **When no presenter is registered the poller now logs one loud error** naming the port and the number of
  waiting alerts, and leaves them pending, so the next silent-monitoring installation reports itself.

  **BREAKING for hosts that embed Keyward:** register an `IKeywardAlertPresenter` — without one, alerts are
  collected but not delivered (and now say so).

- **A host with its own subscription model now owns the audience.** `IKeywardAlertPresenter.OwnsRecipientSelection`
  (default `false`, so the standalone shell is unchanged) makes Keyward skip its per-user opt-ins and pass
  every administrator of the tenant. Without it the two opt-ins stack: a user who subscribed in the host
  still hears nothing, because a second switch — on a Keyward profile page they never visit, defaulting to
  off — silently filters the recipients away before the presenter is ever called.

- **Token-expiry notices reach an embedded Keyward too.** `TokenExpiryEmailService` had the same blind spot
  as the alert poller and moved the same way: the schedule, recipients and the notice mark now live in
  `TokenExpiryNotificationService` in `Am.Keyward.Infrastructure` (registered by `AddKeyward`), the wording
  and delivery go through `IKeywardAlertPresenter.NotifyTokenExpiryAsync`. Without a presenter an embedded
  host let its app tokens run out unannounced; now it logs one loud error and keeps the notices pending.


## [0.11.2-preview] - 2026-08-07

### Fixed

- **Environments are listed along the deployment pipeline again (Development, Test, Production).** The
  backfill in `20260806122206_EnvironmentSortOrder` matched **zero rows** and reported success: it tried to
  escape the tenant-isolation RLS policy with `SystemBypass`, but that key is honoured only by the audit /
  encrypted-version predicates — `fn_TenantAccessPredicate`, which guards RuntimeEnvironments and
  TenantDefaultEnvironments, compares against `SESSION_CONTEXT('TenantId')`, which a migration connection
  does not have. So every `SortOrder` stayed 0 and the display fell back to the tie-break by name, i.e. the
  alphabet: Development, **Production**, Test.
  `20260807125805_EnvironmentSortOrderBackfill` repeats it using the pattern that already works in
  `20260721100701_VaultItemPublicId` — switch the security policy off for the backfill, then on again — and
  only touches partitions whose SortOrder is still all-zero, so a deliberate order is left alone.
  Independently of the data, the ordering now uses `EnvironmentOrder.CanonicalRank` as the tie-break below
  `SortOrder` instead of the alphabet, so an all-zero state can never look wrong again.

## [0.11.1-preview] - 2026-08-07

### Fixed

- **A tenant-less session no longer poisons its pooled SQL connection (production outage 2026-08-07).**
  `TenantSessionContextInterceptor` wrote `TenantId` and `UserId` on every opened connection, and wrote
  them as **NULL** whenever no tenant/user was in scope — which is the normal state for the background
  monitors, the software-client token API and anything else that never reaches the host edge. On a SQL
  Server without the KB4089324 fix the memory of such a NULL write is never reclaimed, so the connection's
  session context creeps toward its 1 MB budget until *every* statement on it fails with error 15665
  («The value was not set for key 'TenantId' because the total size of keys and values in the session
  context would exceed the 1 MB limit»). Because the damage sits on the **pooled** connection, a tenant-less
  background tick poisoned it for whichever user request drew it next.
  A null value is now expressed by **omitting the key** — `SESSION_CONTEXT()` returns NULL for an unset key
  anyway, so the row-level-security predicates are unchanged, and where nothing is in scope the connection
  open costs no round-trip at all. Both call sites share the new `SessionContextCommand`; the audit chain
  interceptor carried the same statement and the same defect.
  Field data: after a deploy restart at 22:26, a 60-second tenant-less timer filled the budget in
  **6 h 56 min** — the first failure at 05:22:36, then 2559 of them. Recycling the app pool clears it but
  only buys the same window again, so this is the actual fix. Affected builds are SQL Server 2017 &lt; CU6
  and 2016 SP1 &lt; CU8 — note that the RTM-GDR branch (14.0.2xxx) is security-only and therefore never
  receives the fix, which is why one server broke while others did not.

## [0.11.0-preview] - 2026-08-06

### Added

- **`KeywardHeartbeat` — the scheduled-job heartbeat as one call.** Every consumer wiring up monitoring
  was about to repeat the same twenty lines with the same three easy-to-get-wrong decisions: skip when no
  service URI is configured, never throw, log instead. The helper owns them:
  `await KeywardHeartbeat.SendAsync(configuration, "Contoso.Nightly.Sync", logger)` reads
  `Keyward:ServiceUri`, pings, and returns whether the heartbeat landed — a missing token, an unreachable
  server or a revoked token are reported as `false`, not thrown, because monitoring must never fail the
  job it monitors. Overloads take an explicit `Uri?` or an `Action<KeywardSecretsOptions>` (explicit
  token, custom timeout, proxy handler). Cancelling the caller's token still propagates.

## [0.10.1-preview] - 2026-08-06

### Added

- **`KeywardSecretsClient.Create(...)` — the client without a DI container.** Pinging from a scheduled task
  or a small console job previously meant building a service collection just to reach
  `AddKeywardSecretsClient`, or hand-assembling an `HttpClient` with the API base path and Bearer header.
  The new static factory takes the same `KeywardSecretsOptions` (service URI, application name → token
  environment variable) and returns a ready client that owns its `HttpClient` — so the documented
  heartbeat is a `using` and one call. The client is now `IDisposable`; an injected `HttpClient` is left
  untouched (it belongs to `IHttpClientFactory`), only a self-created one is disposed. A missing token
  throws naming the exact environment variable it looked for.
- Guidance for the second ping pattern: a **scheduled job pings at the END of a successful run**, which
  proves the run completed rather than merely started (docs/software-client-api.md).

## [0.10.0-preview] - 2026-08-06

### Added

- **Heartbeat monitoring (dead-man's switch) per app token.** The failure an application cannot report
  itself — a scheduled task that never starts sends no error mail, it just goes silent — now raises an
  alarm: on the application's new «Monitoring» tab each app token can get a silence monitor (maximum
  silence; weekday/time watch window evaluated in the app-wide `Keyward:Monitoring:TimeZone`, so a
  Monday-to-Friday job does not false-alarm over its weekend pause; optional all-clear mail; snooze until
  an instant, self-reactivating). A background evaluator (`Keyward:Monitoring`: `Enabled`,
  `CheckIntervalSeconds`) measures the in-window silence since the token's last access and, on an up/down
  transition, writes a `HeartbeatMissed`/`HeartbeatRecovered` alert — visible in the Statistics tab and
  e-mailed on transitions only (no spam during a lasting outage) to administrators who enabled the new,
  separate monitoring opt-in on their profile. Consumers that load their configuration through Keyward
  need no change: every run's secret read is the heartbeat. New table `TokenAccessMonitors` and the
  `NotifyMonitoring` user flag (migration `TokenAccessMonitoring`); localized in all six languages.
- **Explicit heartbeat endpoint `GET /keyward/api/v1/ping`** (and `KeywardSecretsClient.PingAsync()`):
  authenticates the app token and does nothing else — the authentication itself records the access, so a
  long-running service that reads its secrets only at startup can keep its silence monitor fed with a
  periodic one-liner. No new secret, no separate ping URL scheme; the existing Bearer token, rate limiter
  and IP statistics apply.

### Fixed

- The documented `Keyward:TokenAccess` configuration section (`Enabled`, `FlushIntervalSeconds`,
  `RetentionDays`, `SilenceAlertDays`) was never bound — the statistics flush always ran on its defaults
  and the section had no effect. It is now bound; set values apply again.

### Changed

- **Environments keep their set order everywhere — no more alphabetical re-sorting.** Environments now
  carry a display position (`SortOrder`): creation from the default set preserves the set's order
  (Development, Test, Production), a manually added environment appends at the end. Every list that
  previously sorted environment names alphabetically (which put Production before Test) now follows that
  order: the Environments and Data tabs, secret environment badges, the Statistics tab's token rows, and
  the tenant's default-environment administration. Migration `EnvironmentSortOrder` backfills existing
  rows (built-in names in canonical order, other names alphabetically after them).

## [0.9.1-preview] - 2026-08-04

### Fixed

- Application Data tab: on narrow viewports the per-environment value table collapsed onto itself (current
  value, "set new value" input and the new "Last read" column overlapping). The table now keeps a minimum
  width and scrolls horizontally inside its pane instead.

## [0.9.0-preview] - 2026-08-04

### Added

- **Per-secret read statistics — "is this secret still used?".** Every successful software read of a
  secret value is now recorded per (secret, environment): last read at, last read source (client token vs
  in-process host code) and a total read count. The application's Data tab shows a new "Last read" column
  per environment (with the total count as tooltip); a value never read by software shows "Never read".
  Management views (the Data tab itself) deliberately do NOT count — only the software-client API and
  in-process `ISoftwareSecretService.ReadAsync` reads do. Recording is in-memory on the hot path and
  persisted batched by the existing access-statistics flush (section `Keyward:TokenAccess` governs
  Enabled/FlushIntervalSeconds); unlike the token counters these rows are never retention-trimmed, since
  "when was this key last read" is exactly the long-term signal. New table `SecretReadAccesses`
  (migration `SecretReadStatistics`); `SecretEnvironmentValue` gained optional `LastReadAt` /
  `LastReadVia` / `ReadCount` fields (additive).

## [0.8.0-preview] - 2026-08-04

### Added

- **Bulk import of applications and secret keys** on the Applications page ("Import…" below the new-app
  field, managers only). Paste an indented text list (application per line, keys indented), a JSON object
  mapping application names to key arrays, or a whole appsettings.json whose configuration paths become the
  keys of one named application — values are never read from the input. Check shows a diff preview against
  the current state first; Import is additive and idempotent: existing applications are reused, existing
  keys skipped, nothing is overwritten or deleted, and new applications start with the tenant's default
  environment set (including their pending app tokens). Imported keys exist without a value in any
  environment until one is set in the Data tab (new `ISoftwareSecretService.CreateSecretAsync`).

### Changed

- The built-in default environment set for new applications is now **Development / Test / Production** —
  the rarely used "Preview" environment was removed. Existing applications keep whatever environments they
  have (remove a leftover Preview per application in its Environments tab; deleting an environment removes
  its secret values and revokes its tokens). Tenants with a customized default set are unaffected.
- Client-token deployment snippet: the PowerShell block now prints the CURRENT machine-wide variable value
  (`GetEnvironmentVariable`) before overwriting it, so the operator sees what is being replaced and can
  note it for a rollback. The token note field's placeholder now suggests recording the computer name the
  token is used on; the name field gained a placeholder/tooltip.

### Fixed

- Client-token detail card opened with EMPTY name/note inputs when reached via Rotate / Generate / Issue
  (only a row click populated them) — overwriting the token's name with a blank value was one save away.
  All paths that open the card now load the current name and note.

## [0.7.2-preview] - 2026-07-31

### Fixed

- **Blazor circuit crash under concurrent loads** ("A second operation was started on this context
  instance"). All infrastructure services now create a short-lived `KeywardDbContext` per operation from a
  scoped `IDbContextFactory` instead of sharing the circuit-scoped context — in Blazor Server the DI scope
  is the whole circuit, so two overlapping component lifecycles (e.g. switching to the Statistics tab while
  the page's handler was still running) raced on one context and killed the circuit. Audit entries are
  staged on the same per-operation context (`DbAuditSink` gained a context-parametric overload), so an
  audit record still commits atomically with its business write, and `AuditChainInterceptor` keeps its
  per-save state per context, since one scoped interceptor instance is now shared by all of a scope's
  contexts. Endpoint/startup code keeps injecting the scoped context directly (the factory registration
  also provides it).

### Changed

- Reference shell: circuit `DetailedErrors` are now enabled in Development, so an unhandled circuit
  exception shows its full stack trace in the browser console instead of the generic termination message
  (never enabled outside Development).

## [0.7.1-preview] - 2026-07-30

### Changed

- Dependency refresh: all Microsoft.* packages updated to 10.0.10 (EF Core trio in lockstep) and MSTest
  to 4.3.2; the CI/release workflows now use actions/setup-dotnet v6. No functional changes.

## [0.7.0-preview] - 2026-07-30

### Added

- **`KeywardVersion.Current`** (`Am.Keyward.Core.Support`) — the semantic version of the loaded Keyward
  assemblies, read from the assembly's informational version (SourceLink build metadata stripped), so host
  status/about pages can display which Keyward version is actually running without maintaining a constant.

## [0.6.0-preview] - 2026-07-30

### Added

- **Token access statistics with a «Statistics» tab per application.** Every authenticated software-client
  read is now counted — in memory on the hot path, persisted batched (default every 60 s) — so each app
  token shows **when it was last used and from which IP** (token list + details): the signal that makes
  revoking and zero-downtime rotation observable instead of blind. The new tab shows requests per day and
  token (last 14 days, bars), the IPs each token has been seen from (first/last sighting), and recent
  access alerts. Data is pre-aggregated per UTC day (no row per request), trimmed after a retention window
  (default 90 days), and — like the token table — installation-global with reads always scoped through the
  application. Config section `Keyward:TokenAccess` (`Enabled`, `FlushIntervalSeconds`, `RetentionDays`,
  `SilenceAlertDays`).
- **Rule-based access alerts, optionally by e-mail.** Two sharp, low-noise rules: a token used from a
  **never-seen IP** (the classic leak signal; the very first IP is baseline, not an alert), and a token
  **active again after a long silence** (default 30+ days). Alerts always appear in the Statistics tab;
  administrators can additionally opt in on their profile (a second toggle next to the expiry one) to
  receive them by e-mail, grouped per run and localized like the expiry mails.

- **`Am.Keyward.Client` — the consumer package for deployed applications.** One call in `Program.cs`
  (`builder.Configuration.AddKeywardSecrets(...)`) loads the application's secrets from the software-client
  API straight into `IConfiguration`: the token is resolved by the same per-application environment-variable
  convention the deployment PowerShell snippet sets (`Bvd.Li.Toolbox` → `KEYWARD_BVD_LI_TOOLBOX_TOKEN`), the
  startup load retries with backoff and fails the host loudly when no token is deployed or the server is
  unreachable (opt out with `Optional`), and an optional `ReloadInterval` re-reads periodically and raises a
  configuration reload on change (keeping the last known good values when a refresh fails). A typed
  `KeywardSecretsClient` (registered via `AddKeywardSecretsClient`, `IHttpClientFactory`-based) covers
  on-demand runtime reads. The package is deliberately lightweight: no server-side dependencies, only the
  wire contracts.
- **`Am.Keyward.Contracts` now carries the shared wire conventions.** `SecretResponse`, the default API base
  path (`KeywardApiDefaults.BasePath`) and the token env-var derivation (`KeywardTokenConventions`,
  previously a static on `KeywardUiOptions`) moved there, so server and client share one definition.
  **BREAKING:** callers of `KeywardUiOptions.DeriveTokenVariableName` use
  `KeywardTokenConventions.DeriveTokenVariableName` now, and `KeywardApi.SecretResponse` became
  `Am.Keyward.Contracts.SecretResponse`.

## [0.5.0-preview] - 2026-07-29

### Added

- **A freshly issued app token comes with the PowerShell to deploy it.** Under the one-time token, the
  «Client-Tokens» tab now shows a copyable block that puts the token into a machine-scope environment
  variable on the target host and verifies it with an `Invoke-RestMethod` call against that environment's
  `GET /secrets`. The variable is named **per application** (`Bvd.Li.Toolbox` →
  `KEYWARD_BVD_LI_TOOLBOX_TOKEN`; diacritics folded, punctuation collapsed to `_`), so several applications
  can be deployed to one host without colliding. Two new host options on `KeywardUiOptions`:
  `TokenEnvironmentVariableName` (a fixed name that replaces the derived one, for installations whose
  applications all read the same variable) and `ClientApiBasePath` (default `/keyward/api/v1`, for hosts
  that map the client API elsewhere). The base URL comes from `PublicBaseUrl`, falling back to the running
  instance's own address.

## [0.4.0-preview] - 2026-07-29

### Added

- **Secret keys can be renamed.** The «Daten» tab of an application now offers «Umbenennen» on the selected
  key (e.g. `orderdesk-apikey-51833` → `orderdesk-apikey-51833-balleristo`). The stored values and their
  version chain are untouched — the encryption envelope binds the secret's ID, not its key, so nothing is
  re-encrypted. Renaming onto an existing key is rejected (case-insensitively, like creating one), and the
  UI warns that deployed software reading the old key must be updated too. New API:
  `ISoftwareSecretService.RenameSecretAsync` (tenant-scoped, software-operator gated, audited).

### Fixed

- **Icons on action buttons inside a list row were unreadable.** The row rule painted *every* icon below a
  `.list-row` in the muted grey text colour — including the icon of a nested button, so the «+» on the
  primary-purple «Token ausstellen» rendered grey-on-purple. An icon inside a nested button now inherits
  that button's own foreground (which also makes an `.icon-btn`'s hover colour reach its glyph).
- **Button and badge labels no longer break mid-phrase** («Token / ausstellen», «Kein / Token»): both are
  `white-space: nowrap`, and the row's name column shrinks (ellipsis) first when a row runs out of width.

## [0.3.1-preview] - 2026-07-22

### Fixed

- **`VaultItemPublicId` migration no longer fails under Row-Level Security.** The migration backfills a unique
  `PublicId` for existing rows *before* creating the unique index, but `VaultItems` carries the
  `TenantIsolationPolicy` RLS policy and the migrator runs **without a tenant `SESSION_CONTEXT`**, so the
  FILTER predicate hid every existing row from the backfill `UPDATE` (0 rows touched). The rows kept the empty
  GUID, `CREATE UNIQUE INDEX` (not RLS-filtered) then collided on the duplicates, and the whole migration
  rolled back — which also blocked every later migration (`SoftwareManagerFlag`, …), leaving Keyward
  **UNAVAILABLE** on any database that already had vault items (observed on the toolbox Prod/localhost DBs).
  The migration now disables `TenantIsolationPolicy` around the backfill + index creation and restores it
  (guarded, so it is a no-op if the policy isn't present). The old body never succeeded anywhere (it always
  rolled back), so the corrected version applies cleanly on the next migration run. Requires the migrator
  identity to hold `ALTER ANY SECURITY POLICY` (already required by the RLS policy migration itself).

## [0.3.0-preview] - 2026-07-22

### Added

- **Client-token validity is choosable again.** The «Client-Tokens» tab shows a validity select on each
  environment row: minting/issuing offers 1/10/30/60/90/180/360 days or «nie» (default 90); rotating an
  active token defaults to «Beibehalten» (keep the current lifetime), or a fresh window, or «nie». (It had
  been fixed at 90 days when the software pages were consolidated.) **BREAKING (API):**
  `ISoftwareClientTokenService.RotateAsync` now takes an explicit `TokenExpiryChange` (`Keep` / `Never` /
  `On(date)`) instead of a nullable date — the old `null` was overloaded as "keep" and could not express
  "never". Callers with only a nullable date use `TokenExpiryChange.FromNullableKeep(...)`.

- **`AppUser.IsSoftwareManager` — a narrow "manage the software side" capability.** Distinct from
  system-admin / tenant-admin (which grant everything), it lets a host bind a user who may manage
  applications, their environments, per-environment data and client tokens — but can never read team-vault
  passwords, manage groups, edit tenant default environments or use break-glass. Requires the
  `SoftwareManagerFlag` migration (adds a `bit` column, default false). Exposed via
  `IProjectService.CanManageAsync` for UI gating.

### Changed

- **BREAKING (hardening): software mutations by an attributed user now require an operator.** `ProjectService`,
  `SoftwareSecretService` and the client-token service gate their mutations (create/rename/delete application,
  add/rename/delete environment, store/delete secret, mint/rotate/revoke token) on the acting user being an
  operator: system-admin OR tenant-admin OR software-manager. A **null** actor is a trusted/system caller (the
  management API authorizes at the HTTP layer; seed/system operations attribute no user) and is not gated —
  only a concrete UI user is. Read paths (the token-authenticated client API) stay tenant-scoped.
- **BREAKING (hardening): creating a TEAM vault requires tenant membership.** `VaultService.CreateTenantVaultAsync`
  requires the creator to be a member of the current tenant (or a system admin), so a bound non-member — e.g. a
  software-manager-only host role — cannot create one and (share candidates being members) can never be granted
  one either. Personal vaults are tenant-less and owner-owned (gated by owner scope alone); vault LIST/READ stay
  grant-filtered, so a non-member simply sees nothing without a hard error.

- **BREAKING: the software side is now ONE page.** The Applications page holds an application's environments,
  its data (per-environment secret values) and its client tokens as four tabs — «Applikation», «Umgebungen»,
  «Daten», «Client-Tokens» — instead of three separate nav entries that each duplicated the application list.
  The standalone routes **`/amkeyward/secrets` and `/amkeyward/tokens` are removed** (no redirects), as are
  `KeywardRoutes.SoftwareCredentials` / `.ClientTokens`; consumers linking to them must point at
  `KeywardRoutes.Applications`. The «Daten» tab is a two-pane master-detail (keys left, per-environment
  values right) with «Schlüssel hinzufügen»; the «Client-Tokens» tab shows **one row per environment**
  (the model already auto-creates a pending token slot per environment). New reusable components
  `Software/SecretsPanel` and `Software/TokensPanel`. Terminology: the feature reads «Applikations-Daten»
  (tab «Daten»); code identifiers and the `/keyward/api/v1/secrets` client contract are unchanged. The
  token-expiry e-mail now links to the Applications page.

- **Vault «Einträge» tab is a two-pane master-detail.** The entry list stays on the left; the right pane
  shows the selected entry's detail — with edit/delete in its header and deliberately **no close button**
  (clicking another entry simply replaces the pane). «Eintrag hinzufügen» sits at the pane's top right,
  docked inside the detail/empty card's header (not floating above it), and opens the add form in the pane.
  The same two-pane + docked-add-button layout applies to the applications «Daten» tab. Deep links and
  search hits open their entry in the same pane. Stacks vertically on narrow viewports.

- **Tab bar renders as a bordered tab area.** `KeywardTabBar` gains a `ChildContent` mode: bar + the active
  tab's content framed by ONE border and radius (mirrors am.ui's `AmTabArea`, which this package cannot
  reference) — the segmented bar keeps its muted-pill styling. The vault pages («Einträge» /
  «Tresor-Einstellungen») and the applications page («Umgebungen» / «Applikations-Einstellungen») use it;
  a read-only applications view (no tab bar) keeps its unframed layout. Without `ChildContent` the bare
  bar renders as before.

### Added

- **Break-glass UI (`/amkeyward/breakglass`) — the dual-control emergency access is now operable.** A new
  System-Admin-only page drives the full flow: request access to a team vault with a mandatory reason, a
  **different** admin approves or rejects (self-approval is blocked and labeled), and the requester (or
  approver) consumes the approved request within its validity window. New service surface:
  `IBreakGlassService.IsSystemAdminAsync` (UI gating), `ListTargetVaultsAsync` (team-vault picker — metadata
  only, the one place an admin sees vaults they hold no grant on), and `ListGrantsAsync` (history with display
  names resolved). Localized in all six languages; the reference shell links the page in its admin section
  (embedded hosts place it in their own admin nav, like Groups).

### Changed

- **BREAKING: consuming a break-glass grant now materializes real access.** `ConsumeAsync` creates a regular
  **Manage** access grant for the *requester* on the target resource (upserting a lower existing grant) —
  visible in the vault's sharing list, enforced by the existing ACL checks, and revocable after the recovery.
  Previously consumption only recorded the event without granting anything. Consumption now requires a
  tenant-scoped target (personal vaults stay out of break-glass scope by design) and throws
  `InvalidOperationException` for a tenant-less one. Consumers of `IBreakGlassService` must implement the
  three new interface members.

- **Shareable deep link per vault item.** Every vault entry now has a short, stable URL
  (`/amkeyward/e/{code}`) you can paste into documentation. Opening an entry reflects it in the address bar,
  and a **"Link kopieren"** button in the detail pane copies the absolute link (a toast confirms). The `code`
  is the item's public id as **Base62** (22 chars, no hyphens/underscores), so a double-click selects the
  whole id when copying. The `EntryLink` resolver page forwards a link to the right vault page with the entry
  opened; an unknown, malformed, or inaccessible link falls back to the vault list rather than erroring (no
  existence leak). The public id is **separate from the item's crypto-bound primary key and survives a
  cross-vault move** (which mints a new key by re-encrypting) — so a documentation link keeps working after the
  entry is moved between vaults. Requires the `VaultItemPublicId` migration (adds a unique `PublicId` column;
  existing rows are back-filled with distinct values).

- **Tabbed detail pane (`KeywardTabBar`).** The vault pages (personal/team) and the applications page now
  group the right-hand detail into tabs instead of a stack of accordion areas — the left-hand list is
  unchanged. Vaults: **«Einträge»** (add entry + item list) and **«Tresor-Einstellungen»** (manage / share /
  folders / import / export). Applications: **«Umgebungen»** (add + quick-hops + list) and, for managers,
  **«Applikations-Einstellungen»**. `KeywardTabBar` is a reusable BlazorBlueprint-styled tab bar. The Secrets
  and Client-Tokens pages keep their single add-and-list layout (no second group to tab).

- **Transient-notification port `IKeywardNotifier`** (`Success`/`Error`/`Info`). Keyward's UI notifications
  ("Vault created", "Moved", errors) go through this port instead of an inline status bar. Standalone, the
  built-in `KeywardToastHost` renders a BlazorBlueprint-styled, auto-dismissing toast (bottom-right, per-kind
  accent); a host overrides `IKeywardNotifier` (registered with `TryAdd`) to route them onto its own toasts —
  e.g. BlazorBlueprint's `BbToast`. Vault **success** feedback now shows as a toast; the inline `.notice` bar
  is reserved for **errors**. See the new "UI design principle" section in the README.

### Changed

- **Vault search field: dropped the leading magnifier icon; the clear (×) is now part of the field.** The
  global vault search on the personal and team vault pages (`VaultWorkspace`) no longer shows a leading
  magnifying-glass icon, and its clear button sits flush at the **end of the input inside the single field
  border** (the input fills the width) instead of as a separate element. Cosmetic only.

- **Clearer, throttled "database unreachable" logging in the ops monitor.** When Keyward is enabled but its
  database cannot be reached (e.g. the `Keyward` connection string is not provisioned for the environment, or
  the `amkeyward_app` login / `amkeyward` schema does not exist yet), `OpsMonitorBackgroundService` now logs a
  single actionable warning naming exactly what to check — instead of a raw `SqlException` stack every hour. It
  stays quiet on the recurring interval until the connection recovers (then logs a one-line "reachable again").
  Genuine, non-database failures still log as an error. `DbException` is treated as an operator/config gap, not
  an internal fault.

## [0.2.1-preview] - 2026-07-14

### Added

- **`KeywardSchemaMigrator.MigrateAsync(connectionString)`** — a reusable helper to apply the `amkeyward`
  schema migrations through a caller-supplied **privileged** connection, so an embedding host no longer has to
  hand-build a `KeywardDbContext` to migrate. This supports the two-login model where the least-privilege
  runtime login cannot DDL: the host migrates via a DDL-capable connection (a dedicated migrator login, or —
  when the schema is embedded in the host's own database — the host's existing privileged connection), while
  runtime queries keep using the least-privilege login with row-level security enforced. Same EF migrations as
  `KeywardDbContext.Database.Migrate()`; idempotent. The design-time factory and the migrator now share one
  internal `NoScope` (no behaviour change to design-time tooling).

## [0.2.0-preview] - 2026-07-07

### Added

- **Localized e-mails (six languages).** Account e-mails (password reset, e-mail confirmation) render in the
  **request culture** — the language the user is viewing the UI in — via `IStringLocalizer<SharedResource>`;
  the background token-expiry notification, which has no request to follow, uses a configured language
  (`KeywardUiOptions.NotificationLanguage` / `Keyward:NotificationLanguage`, English fallback). Subject,
  card header, body, button and footer are all localized (en/de/fr/it/es/pt).
- **Expiry mails link to the app-tokens page.** New optional `KeywardUiOptions.PublicBaseUrl` (shell config
  `Keyward:PublicBaseUrl`): when set, the token-expiry notification carries an "Open app tokens" button
  with an absolute link; without it the mail stays link-free (background jobs have no request to derive a
  URL from).
- **E-mail notifications for expiring app tokens.** A background job checks hourly and e-mails
  administrators when app tokens approach their expiry, on a fixed schedule: 30, 20 and 10 days ahead, then
  DAILY from 9 days (`TokenExpiryNoticePolicy`, unit-tested; per-token dedupe via a new
  `LastExpiryNoticeDaysLeft` column that a rotation resets, migration `TokenExpiryNotifications`).
  Recipients opt in on their **profile page** (new checkbox, visible to tenant/system admins; stored as
  `AppUser.NotifyTokenExpiry`) and must administer the token's tenant. The mail lists each due token with
  its application, environment and expiry date, in the branded card layout via SMTP or maildrop
  (`IAccountEmailSender.SendAsync`); a token is only marked notified after at least one mail went out.

- **Default environments are database-backed and editable under Administration.** New page "Default
  environments" (sidebar, next to Users/Groups): the environment set every NEW application starts with. A
  tenant without custom rows shows the built-in set (Development/Test/Preview/Production) read-only;
  "Customize" copies it into editable rows (add/rename/delete, tenant-admin gated, audited), and removing
  all rows deliberately returns to the built-in set. Existing applications are never touched. New
  `TenantDefaultEnvironments` table (unique per tenant+name, EF tenant filter + row-level security,
  migration `TenantDefaultEnvironments`); `IProjectService.CreateAsync` seeds new applications from the
  tenant's set. Integration test covers built-in → customize → trimmed set → back to built-in.

- **Color themes + dark mode.** The topbar gets a palette menu (Indigo default, Mono, Storm, Midnight,
  Pastel, Amber, Ocean) and a light/dark toggle, per the win-smtp-relay admin pattern: the choice is stored
  per browser in localStorage, applied to `<html>` before first paint (no flash) and re-applied after
  Blazor enhanced navigations (`js/keyward-theme.js`); the controls are plain onclick JS, so they work on
  every page without a circuit. Both the shell variables and the embedded RCL's `--kw-*` variables react
  to `html.dark` / `html[data-theme]` — an embedding host gets themable pages by toggling the same
  class/attribute.

- **Host-configurable product name.** New `KeywardUiOptions.ProductName` on `AddKeywardUi(...)` — shown in
  the browser tab, the sidebar brand, the Home title and the texts that mention the product (localized via
  a format placeholder). The reference shell reads `Keyward:ProductName` from configuration and names the
  demo "Beispiel AG Secrets Verwaltung".

- **Pending app tokens per environment.** Creating an application (and adding an environment) automatically
  creates one app token per environment as a **pending placeholder without a secret** — visible and named
  (`<application>-<environment>`) but unable to authenticate until its first value is minted on the
  app-tokens page ("Generate token value", with an expiry choice; shown once like any issued token).
  Deleting an environment now **deletes** its tokens along with its values (previously they were revoked) —
  they could never read anything again, and the deletion itself stays in the audit chain. The `TokenPrefix`
  unique index is filtered to minted tokens (migration `PendingAppTokens`). Integration test covers the
  create → mint → add/delete-environment lifecycle.

- **Applications as a first-class UI concept.** The domain always scoped software secrets, environments and
  client tokens to a `Project` — the UI now surfaces it (labelled "Application"): a new **Applications**
  page (master-detail) creates, renames and deletes applications (delete confirms and cascades environments,
  secrets and tokens; create seeds the default environment set), and manages **each application's own
  environments** (the standalone Environments admin page moved here, since environments were always
  per-project). The Software-Secrets and Client-Tokens pages get the application as the top level of their
  left tree; the selection is remembered across pages (new circuit-scoped `KeywardUiState`, registered via
  `AddKeywardUi()`). The token name suggestion becomes `<application>-<environment>-`. One application per
  deployed piece of software makes least-privilege the visible default: a token can never read another
  application's secrets. New `IProjectService` (list/create/rename/delete, tenant-admin gated, audited) with
  integration tests. **Breaking (embedding):** `IKeywardWorkspaceContext.ProjectId` is gone — hosts supply
  only the tenant; the application is chosen inside the UI.

- **Client-token lifecycle: reactivate and delete.** A revoked token can be reactivated — its existing
  secret authenticates again, with the expiry date untouched (an expired one stays expired until rotated) —
  and any token can be permanently deleted after a confirmation. Both actions are audited (reactivate as
  Grant, delete as Delete) and covered by an integration test.
- **Tokens show their environment.** The token list and the detail card now display the environment a token
  is bound to (badge in the list, field in the detail grid), and the issue form pre-fills the token name
  with an `<environment>-` prefix that follows the environment selection until you type your own name. The
  name/note edit fields moved from the bottom of the detail card into its header, where the title was.

- **User-friendly UI rework** (navigation + the overloaded vault page), following the win-smtp-relay admin
  patterns. Navigation: grouped sidebar sections ("Vaults" / "Software") with inline SVG icons (new
  `KeywardIcon`, Lucide outlines, zero dependencies); the Home page is now a dashboard of explanatory tiles
  (icon + name + one-line purpose per section). Vaults: the single five-card page became a **master-detail
  workspace** — a tree of vaults and their folders (with item counts and a compact create field) on the
  left, and on the right either the item list (password-manager-style rows: type icon, name, folder, type
  badge) or one item's detail as a **two-column field grid with copy-to-clipboard and reveal/hide buttons**,
  like a browser password manager. A lone vault opens automatically; adding an item preselects the folder
  chosen in the tree. Folders, CSV import, sharing and vault settings (rename + danger-zone delete) live in
  collapsible sections with their explanations inside; deleting an item asks for confirmation. Tokens: the
  issue form opens on demand instead of always occupying the top of the page. All long page intros were
  shortened to one line with the full explanation behind a localized "How does this work?" expander (the
  previous texts were kept, moved to `Page.*.Help`). Item types and share permissions show localized labels.
  Localized in all six UI languages.

- **Branded HTML account e-mails.** Password-reset and e-mail-confirmation mails now render in the shared
  Ardimedia card layout (light page, white card, "AM KEYWARD · Ardimedia" header, bold title, a "bulletproof"
  CTA button with a plain-text link fallback, muted footer) with a plain-text alternative from the same
  source, so HTML and text can't drift apart. Table layout + inline CSS + no images for mail-client safety
  (incl. Outlook Classic), a print stylesheet for A4, and body/footer sizes per `email-typography.md`. The
  SMTP sender ships `multipart/alternative`; the reference maildrop sender writes the card as an openable
  `.html` next to the `.txt`. Self-contained port of the amvs `Am.App.MessageTemplates` card (that library is
  on the private feed and can't be referenced from this public repo).
- **Resend the e-mail-confirmation link from the sign-in page.** Signing in with the right password on an
  unconfirmed account previously just showed "invalid" with no way forward. Now it re-sends the confirmation
  link and says the account isn't confirmed yet. It is gated on the **correct password** (a wrong password
  still gets the same generic message), so it can neither enumerate addresses nor spam arbitrary inboxes — per
  the auth policy. A transient delivery failure is logged, not surfaced.
- **SMTP delivery for account e-mails** (password reset, e-mail confirmation) via MailKit. When
  `AccountEmail:Smtp:Host` is configured the shell sends real e-mail (relay/port/from tunable); otherwise it
  keeps dropping mail to the local `maildrop` folder. Machine-local settings go in a gitignored
  `appsettings.Local.json` (loaded optionally at startup, never committed) — see the new
  `appsettings.Local.example.json` template; pick the relay per LAN/environment per `smtp-relay-hosts.md`.

- **Folder hierarchy (subfolders).** Folders can now nest (new `ParentFolderId`, migration
  `FolderHierarchy`); the tree shows them properly indented per level, creating a folder while one is
  selected creates a subfolder inside it, and deleting a folder moves its child folders AND items up to
  its parent instead of dumping them at the vault root. A parent from another vault is refused. Covered by
  an integration test.
- **Selection-dependent work areas.** What the right pane shows follows the tree selection, always ending
  with the selection's items (title + filter pinned, rows scroll). Vault node: collapsed areas — vault
  settings (and sharing for team vaults), folders (create at root), import, add entry (two-column grid,
  like the detail view) — followed by the vault's root items; a folder behaves like a vault of its own:
  "Folder properties" (rename, create a subfolder, delete with contents moving up), import, add-entry, then
  its items. Vault-level areas never appear under an item's detail or edit view.
- **Move items between folders and vaults — including drag & drop and multi-select.** An item's detail view
  has a "Move to" panel (target vault + target folder); in the list, rows can simply be dragged onto a
  folder or vault node in the tree (the target highlights). Several items at once: Ctrl+click toggles a
  row's selection, Shift+click selects a range — a bulk bar above the list then moves the whole selection,
  and dragging any selected row takes the selection along.
  Within a vault a move is a folder change; across vaults the service decrypts and re-encrypts the content
  under the target vault's cryptographic binding (new item id there, removed from the source) — new
  `IVaultService.MoveItemAsync`/`MoveItemsAsync` (a batch is one atomic SaveChanges), audited on both sides
  and covered by integration tests. **Folders move the same way**: drag a folder in the tree onto another
  folder (it becomes a subfolder) or onto a vault (to its root — another vault takes the whole subtree
  along, folders recreated and every contained item re-encrypted, in one atomic save). A folder can never
  be moved into itself or one of its descendants (`IVaultService.MoveFolderAsync`).
- **Pinned chrome while scrolling.** The sidebar, top bar, page title/description and the global search box
  stay visible; on the vault pages the tree and the content pane scroll independently, and inside the item
  list the heading + filter box stay pinned while only the rows scroll (small screens fall back to normal
  page scrolling).
- **Search across all vaults.** A search box above the vault workspace (personal and team pages) finds
  items in every vault the user can read, matching any field: the item name and the decrypted content —
  login URL, username and note, or the value of the other item types. Login **passwords are deliberately
  never matched** (standard password-manager behavior; the result list says so). Matching happens
  server-side in `IVaultService.SearchItemsAsync` (content is encrypted at rest), debounced in the UI;
  results show the vault and the matched field, and open the item on click. One audit entry per executed
  search instead of one per decrypted item. Covered by an integration test (matches by username/value/name
  across two vaults, never by password).
- **Vault export (browser-compatible CSV).** A vault's LOGIN items can be exported as an Edge/Chrome-
  compatible CSV (`name,url,username,password,note`) and re-imported here or into a browser — the writer
  and parser share one format definition (`EdgePasswordCsv`, moved to Core, round-trip covered by an
  integration test including quoting). Personal vaults: the owner exports; **team vaults: tenant admins
  only** (a Manage grant is deliberately not enough) — enforced server-side and covered by a test. The UI
  warns that the file contains plain-text passwords; one audit event per export. Download works without
  any JavaScript (data-URL anchor).
- **Software credentials and client tokens as master-detail.** Both pages now follow the vault pattern:
  the keys/tokens as a selection list on the left, the selected entry's details on the right (secrets: the
  per-environment value table with reveal; tokens: prefix/created/expires/note as a field grid with
  rotate/revoke and inline rename) plus a collapsed "add"/"issue" area. Deleting a credential and revoking
  a token now ask for confirmation.
- **Groups: share a vault once with "IT" instead of each person.** New tenant groups (page "Groups" under
  the Administration nav section, after Users; same master-detail pattern as the vaults — groups as a tree
  on the left, the selected group's areas on the right: group settings, add member, then the member list):
  tenant admins create/rename/delete groups; members are managed by tenant admins or the group's own
  admins (role member / group admin). The team-vault "Share" area now offers **people and
  groups** as principals, shows who holds which grant (group shares are badged) and can **revoke** any
  grant. Authorization and the shared-vault list honor group grants (a member sees and reads a vault shared
  with their group; leaving the group or revoking the grant takes it away). New tables `UserGroups` /
  `GroupMemberships` (tenant-scoped: query filter + row-level security, migration `Groups`), new
  `IGroupService`, `ShareWithGroupAsync`/`RevokeShareAsync`; every mutation audited; covered by integration
  tests (access via group until revoked; lifecycle restricted to tenant admins).
- **Vault guidance for first-time users.** With no vault selected, the workspace explains why a vault gets a
  name and when several vaults make sense (with concrete examples), offers clickable name suggestions
  (Private/Work/Family/Banking; IT/Accounting/Infrastructure/Customers for team vaults) that prefill the
  create field, and — when no vault exists yet — a one-click default vault. The Home dashboard is grouped
  into two labelled sections (vaults for people / software credentials for applications), two example-rich
  tiles per row.

- **Tenant-role management and account deletion in the admin area.** The user administration
  (`/account/admin/users`, system admins only) now shows each account's tenant role (member / tenant admin)
  and can promote or demote it; the last tenant admin can never be demoted (guarded in the UI and
  server-side). Accounts can be **deleted** (offboarding) after an inline confirmation: the Identity login,
  tenant memberships, access grants and personal vaults are removed — never yourself, never the last tenant
  admin, never the last system admin; the domain user row is kept so the audit chain's actor references stay
  intact. Administration is also reachable from the left navigation (a new "Administration" group, visible
  to system admins only). Every action is audited.

### Changed

- **Account e-mails carry the configured product name.** Password-reset, e-mail-confirmation and the
  token-expiry notification now use `KeywardUiOptions.ProductName` in the subject, the card header and the
  body texts (previously hardcoded "AM KEYWARD").

- The freshly issued/rotated token value is now strictly one-time per page visit: any navigation (or
  switching the application) discards it — previously it could still be on screen after leaving the
  app-tokens page and returning.
- The app-token list is sorted by name (it was newest-first), matching applications, environments and
  secrets, which were already alphabetical.

- **"Add secret" no longer silently upserts an existing key.** Creating a secret whose key already exists
  now shows "the key already exists — select it on the left" instead of writing a new value version to the
  existing key (changing an existing key's values is the per-environment table's job). The add area's
  feedback ("Secret … created." / duplicate warning) now appears inside that area instead of below the
  detail card.

- **Larger action buttons** (shell + embedded UI) for a friendlier, easier-to-hit look; the compact
  `btn-sm` inline actions grew slightly too.
- **User-focused Home tagline** in all six languages (what the product does for its users, in three
  sentences) instead of the technical "open-source, .NET-native …" line.
- The topbar user menu no longer duplicates the "Users" administration link — user administration lives
  only in the sidebar's Administration group.

- **App-token names are unique per application** (on issue and on rename), so tokens stay identifiable in
  lists and audits. Multiple tokens per (application, environment) remain deliberately allowed — one per
  deployed host, or an overlap token during a zero-downtime swap — they just need distinct names.
- **App-token names are auto-assigned by default.** The name field on the issue form is optional: left
  empty, the server names the token `<application>-<environment>` (numbered `-2`, `-3`, … when taken); a
  custom name (e.g. a host/purpose suffix) stays possible. The environment badge was dropped from the token
  list and detail header — the environment is in the name and in the detail's Environment field anyway.

- **UI rename: "Client tokens" → "App tokens"** in all six languages, matching the new Applications concept
  (a token always belongs to one application). Routes, resource keys and code identifiers
  (`SoftwareClientToken` etc.) are unchanged.

- Team-vault naming guidance now also shows **function/task-based vaults** ("Online orders", "Contracts")
  alongside the team/department, customer/project and infrastructure examples — with matching suggestion
  chips (all six languages).

- Account-e-mail subject/content is now defined once (`AccountEmailMessages`) and shared by both the SMTP and
  maildrop senders, so every transport renders the identical message.

- **Admin-definable environments.** A project's environments are no longer a fixed set: they have their own
  "Environments" page in the Administration nav section (next to Users and Groups) — everyone can see them,
  tenant admins (and system admins) manage them: **add, rename and delete** (delete asks for confirmation;
  it removes the environment's secret values and its app tokens (initially revoked; later changed to
  delete, see the pending-app-tokens entry) — values and tokens bind by id,
  so a rename follows automatically everywhere; the project's last environment cannot be deleted). New
  `ISoftwareSecretService` methods `ListEnvironmentsAsync`/`AddEnvironmentAsync`/`RenameEnvironmentAsync`/
  `DeleteEnvironmentAsync`, all audited and covered by an integration test. The environment selects for
  secrets AND client tokens are sourced from the project's live list instead of being hardcoded; new
  environments appear immediately in every secret's value table.
- **"Software credentials" renamed to "Software secrets"** (all six languages, including every text that
  referenced the section) — the values are secret configuration values per environment (API keys,
  connection strings, signing keys), not only credentials; the domain model already called them
  `SoftwareSecret`. Routes and code identifiers are unchanged.
- **Client-token usability.** The expiry when issuing is now a choice (1/10/30/60/90/180/360 days or
  never, default 90); the "Prefix" field is labelled "Identifier (token start)" — it is the token's visible
  beginning for recognizing which token is configured where, not a second credential. The secrets value
  table gained a per-environment reveal eye (in addition to the all-values toggle) and the current/new
  value columns now share the full available width.

### Fixed

- **Deleting a vault now deletes its items and their encrypted versions** (new
  `FK_VaultItems_Vaults_VaultId` cascade, migration `VaultItemCascadeAndNameConstraints`) — previously
  `VaultItems` had no foreign key, so a vault or account deletion left the items' ciphertext orphaned in
  the database forever (invisible to every query, but retained). The migration also removes any existing
  orphaned item rows. Found in the 2026-07-07 deep review.
- **Race-proof name uniqueness in the database**: unique indexes on `Projects(TenantId, Name)` and
  `SoftwareClientTokens(TenantId, ProjectId, Name)` back the application-level checks (same migration;
  pre-existing duplicates are suffixed `-dupN`).
- **Embedding no longer requires host localization setup**: `AddKeywardUi()` registers `AddLocalization()`
  itself and the RCL carries a `ResourceLocation` assembly attribute, so the Keyward strings resolve
  regardless of the host's `ResourcesPath` (previously a foreign host crashed without `AddLocalization`
  and showed raw resource keys without `ResourcesPath = "Resources"`).
- **Token-expiry mails are per-tenant isolated**: one failing tenant no longer aborts the run for the
  remaining tenants, and the dedupe marks are saved per tenant — previously a failure after a successful
  send could re-send identical notices on the next run.
- **Bulk credential deletion is fully audited**: deleting an application or an environment now writes one
  audit entry per removed app token (plus the project/environment entry), keeping the per-token lifecycle
  trail complete.
- Rolling back the `PendingAppTokens` migration no longer fails when pending placeholders exist; switching
  applications on the app-tokens page no longer briefly shows the previous application's tokens.
- Documentation corrected against the code (2026-07-07 deep review): README embedding guide rewritten as a
  complete, verified checklist (prerequisites incl. `AddCascadingAuthenticationState`/`AuthorizeRouteView`,
  domain-data bootstrap of Tenant/AppUser/TenantMembership, tenant circuit handler, `MapKeywardClientApi` +
  `UseRateLimiter`, `MapKeywardApi`, antiforgery-after-auth order, `.kw-fill` host CSS, published preview
  packages instead of "no packages yet", `Am.Keyward.AspNetCore` in the reference list); the
  software-client API doc gained the token lifecycle (pending placeholders, auto-names, uniqueness,
  reactivate/delete, rotation window restart, expiry e-mails) and dropped the stale "no tenant membership
  check" warning; the runbook no longer promises an unimplemented 90-day vault retention and reflects the
  system-read bypass; the database-logins doc reflects the self-provisioning test setup.

- **Rotating an (expired) token now actually renews it.** Rotation previously replaced only the secret and
  kept the old absolute expiry — rotating an expired token produced a new token that was dead on arrival,
  and the Created date never changed. Rotation now restarts the validity window: Created becomes the
  rotation time and, unless a new expiry is passed, the ORIGINAL lifetime is re-applied from now (a 10-day
  token becomes a fresh 10-day token; a never-expiring one stays never-expiring). Covered by an integration
  test.
- **Antiforgery failure on admin form posts.** `app.UseAntiforgery()` ran before
  `UseAuthentication`/`UseAuthorization`, binding every antiforgery token to the anonymous user; the first
  form POST on an authenticated page (e.g. disabling a user) then failed with "the provided antiforgery
  token was meant for a different claims-based user". The middleware now runs after authentication, as the
  framework requires. Anonymous account pages (login/register) never tripped it, which is why it went
  unnoticed.
- **Permanent horizontal + vertical scrollbars.** The shell was missing a global `box-sizing: border-box`,
  so the content area (`width:100%` plus padding) grew slightly beyond the viewport on every page.
- **Vault share candidates are scoped to tenant members.** The "share with user" dropdown listed every
  installation-global user — including test residue and, in a shared installation, other tenants' users.
  Candidates now come from explicit `TenantMemberships`; the reference shell ensures a demo-tenant
  membership for each UI user at sign-in (existing users are backfilled on their next sign-in).
- **Integration tests use their own database.** The tests ran against the app's dev database (`amkeyward`)
  and polluted it with hundreds of seeded test users; they now target a dedicated `amkeywardtest` database
  (locally and in CI), and the login-provisioning script targets the test database taken from the
  connection string instead of a hardcoded name.

## [0.1.1-preview] - 2026-07-06

### Added

- **New `Am.Keyward.AspNetCore` hosting-glue package** so an embedding host no longer copy-pastes the
  wiring from the reference shell. It provides `KeywardClaims` (the `keyward:user_id` /
  `keyward:is_system_admin` claim names, one source of truth), `app.UseKeywardCurrentUser()` (HTTP middleware
  that establishes the server-authoritative current user from the principal) and `AddKeywardBlazorUserScope()`
  (the Blazor Server circuit-handler counterpart). It is identity-provider-agnostic — the host's auth layer
  stamps the claims (ASP.NET Identity, external OIDC, ...), this package consumes them — so it forces no
  ASP.NET Core Identity dependency. Tenant selection stays the host's own concern. The reference shell now
  consumes the package instead of hand-rolling the middleware and per-circuit user handler.
- **E-mail confirmation on registration (enumeration-safe).** Registration now creates the account inactive
  and sends a confirmation link (`RequireConfirmedAccount`); it always shows the same "check your e-mail"
  result whether or not the address is already registered, so it no longer leaks account existence via a
  duplicate-e-mail error. A new `/account/confirm-email` page activates the account from the link, after which
  the user can sign in (an unconfirmed account cannot). Delivery reuses `IAccountEmailSender` (reference
  maildrop sender); localized in all six UI languages.
- **Pluggable KEK provider.** A new `AddKeyward(connectionString, Func<IServiceProvider, IKekProvider>)`
  overload lets a host supply its own key-encryption-key provider (Azure Key Vault / AWS KMS / HSM), so the
  raw KEK need never enter the application process — the previous `byte[]` overload now delegates to it and
  stays for the file/dev case. A new `KeyRingKekProvider` holds the current KEK version plus prior versions,
  so a KEK rotation can wrap new values under the new version while existing values still unwrap under their
  original one during the overlap. (A background re-wrap job that migrates existing values to the new version
  is still to come; the provider is the enabling piece.)
- **Self-service password reset.** Forgot-password and reset-password pages (statically rendered): a user
  requests a single-use reset link and sets a new password. A successful reset **clears a brute-force lockout**
  so the user regains access immediately (but never clears an administrative disable). The flow is
  enumeration-safe (the forgot page always shows the same confirmation) and links from the sign-in page.
  Delivery goes through a new `IAccountEmailSender`; the reference shell ships a file **maildrop** sender
  (writes the e-mail to a local folder, configurable via `AccountEmail:MaildropPath`) that a real deployment
  replaces with an SMTP sender.
- **Admin user-management UI** (system-admin only, at `/account/admin/users`): shows each account's status
  (active / locked out / disabled) and lets an admin **unlock** a brute-force lockout, or **disable** and
  **re-enable** an account. This is the recovery path the auth policy requires beyond lockout auto-expiry
  (the only way back in for an administratively disabled account, and the fast path for a stuck user). An
  admin cannot disable their own account; every action is audited. Statically rendered, antiforgery-protected.

### Security

- **Software-client token lifecycle is now audited.** Issuing, rotating, revoking and updating a token
  writes a tamper-evident audit-chain entry (attributed to the acting user), so minting or revoking a
  credential leaves a trace; previously these operations wrote nothing.
- **Admin secret access is now attributed.** The management API resolves the signed-in user, and the
  software-secret service records that actor on store/read/delete (and the UI secret-detail read) instead of
  a null actor. The machine (token) read path stays unattributed, as it has no user.
- **A local user is now unique by external id.** A filtered unique index on `Users(ExternalId)` for local
  (null-issuer) accounts, plus a SQL app-lock around the just-in-time user creation, so two concurrent
  first-time sign-ins can neither create duplicate `AppUser` rows for one user nor both become System Admin.
  Migration `LocalUserUniqueIndex`.
- **The tenant-less (personal-vault) audit hash chain no longer forks.** The audit-chain writer reads the
  chain head on the app connection, which is subject to row-level security; while a tenant was in scope (every
  Blazor circuit) the head of a `TenantId = null` chain was hidden, so each personal-vault operation re-sealed
  sequence 1 and the tamper-evident chain silently forked (and health went Unhealthy). A trusted, FILTER-only
  `SESSION_CONTEXT('SystemBypass')` read bypass — set only by the audit writer around its head read — lets it
  see the correct head. BLOCK predicates never honor the bypass, so no cross-tenant write is ever enabled.
- **The ops-monitor and KEK-integrity sweeps are no longer blind.** Running tenant-less, they were filtered by
  RLS to zero rows, so the KEK-integrity check falsely reported "consistent, 0 checked" and no tenant's audit
  chain was verified. They now run under the same FILTER-only system-read bypass (`SystemReadScope`), so they
  scan every tenant's encrypted versions and audit chains. Migration `AuditSystemReadBypass`.
- **The management API now verifies tenant membership** before it trusts the route's `{tenantId}`. Previously
  it set the server-authoritative tenant scope straight from the caller-supplied route id with only an
  "authenticated" check, so any signed-in user could read/write another tenant's software secrets and
  mint/rotate/revoke its tokens. A new `ITenantMembership` port gates the route tenant against the signed-in
  user's membership (system admins are members of every tenant); non-members get 403. New `TenantMemberships`
  table + migration.

- **Data Protection key ring is now persisted** (reference shell) to `%ProgramData%\Ardimedia\Am.Keyward\keys`
  with `SetApplicationName("Am.Keyward")` and DPAPI at-rest protection on Windows, best-effort with a
  fall-back to the default store if the folder is not writable. Previously the key ring lived at the
  framework default location, so every app restart/redeploy regenerated the keys — signing all users out and
  invalidating outstanding Identity reset/confirmation tokens.
- **Password policy raised to a 12-character minimum** (require upper/lower/digit; symbols not mandated) on
  Identity and on the registration form, up from the framework default of 6.
- **"Remember me" is now opt-in.** The login page ships an unchecked "keep me signed in" box; sign-in and
  registration no longer force a persistent cookie (`isPersistent` was hardcoded `true`), so on a shared or
  kiosk device the next person no longer inherits a signed-in vault session.
- **Software-secret decryption pins the AES-GCM tag length** to the 16-byte constant instead of trusting the
  stored (DB-writable) tag length, and rejects any value whose tag length differs — closing a
  tag-truncation forgery-resistance downgrade.
- **The read-API rate limiter no longer keys its in-memory partitions on the raw bearer token** — it hashes
  the Authorization header (SHA-256) so a limiter dump reveals no token plaintext.
- **Break-glass grants now carry an optimistic-concurrency token** (SQL Server rowversion), so two racing
  approve/reject/consume calls can no longer both succeed — an approved single-use grant cannot be consumed
  twice. `ConsumeAsync` additionally re-checks system-admin (mirroring request/approve/reject), so a user
  de-privileged after approval can no longer consume an outstanding grant. Migration `BreakGlassConcurrency`.

### Fixed

- Embedded UI (`Secrets` page): saving or creating a secret value called the busy-guarded `ViewAsync`
  from inside an already-running guarded action, so it early-returned — the detail view was never
  refreshed and the just-entered plaintext value was left in the input with Save still enabled. Extracted
  an unguarded `LoadDetailAsync` loader and clear the add-value field after a successful create.
- Rotating a software-client token without an explicit new expiry silently cleared its expiry (turning a
  time-limited token into a non-expiring one); rotation now preserves the token's existing expiry unless a
  new one is supplied.

### Changed

- **`AddKeywardSoftwareClientApi` now registers the read API's per-token rate-limiter policy itself**, so a
  host can call `MapKeywardClientApi()` without hand-registering the `keyward-software-client` limiter (which
  the endpoint requires — previously a runtime footgun for embedders). It composes with any limiter the host
  registers, and the limits are tunable via an options lambda; the host still adds `app.UseRateLimiter()`. The
  reference shell dropped its ~20 lines of limiter wiring.
- **CI now runs the integration/isolation tests against a real SQL Server.** A new `integration-tests.yml`
  workflow stands up a SQL Server service container (Developer edition) on Linux, so the tenant-isolation,
  row-level-security and audit-chain guarantees are actually exercised on every push/PR — the existing
  `windows-latest` build (`ci.yml`) and the release pipeline are untouched. With `CI=true` an unreachable
  database now fails the build instead of silently skipping the integration tests.
- **Test database bootstrap is now self-contained and config-driven.** The integration tests read their
  connection string from `appsettings.json` (localhost default),
  overridable by `ConnectionStrings__Keyward` so CI can point at a SQL-auth server (password from a CI secret,
  never committed). An assembly bootstrap applies the migrations (creating the schema, no separate `dotnet ef`
  step) and provisions the least-privilege `amkeyward_app` login from `db/setup-logins.sql` with generated
  passwords — so the SQL Server row-level-security test now runs in every test run instead of being skipped
  unless an operator set `KEYWARD_APP_TEST_CONNECTION` by hand.
- **Breaking (library API):** the central access-policy port `IAuthorizationService` is renamed to
  `IKeywardAccessPolicy`, so it no longer collides with ASP.NET Core's
  `Microsoft.AspNetCore.Authorization.IAuthorizationService` in an embedding host (no more alias-`using`).
  Consumers referencing the port by name update to the new name; behaviour is unchanged.
- Blazor circuit retention raised to 30 minutes (`DisconnectedCircuitRetentionPeriod`) so a short network
  drop or device sleep returns to a live session instead of a full reload.
- The audit-chain append lock is now **per tenant** (`Keyward_AuditChain_{tenantId}`) instead of one
  installation-wide lock, so audited operations (including reads) for different tenants no longer serialize
  against each other. A multi-tenant save takes its locks in a deterministic order to avoid deadlock.
- The scoped `KeywardDbContext` now **clears its change tracker after each save**, so a long-lived Blazor
  Server circuit no longer accumulates tracked entities (memory) or serves stale, identity-resolved reads
  after another circuit updated a row. This gives the long-lived context short-lived-context behaviour
  between operations without the larger `AddDbContextFactory` refactor (which would rewire the shared audit
  unit-of-work across the persistence layer for a perf-only gain); safe because no operation reuses a tracked
  entity across two saves.

- Accessibility and layout hardening of the embedded UI pages (`Secrets`, `Tokens`, `VaultWorkspace`) and
  the reference shell's `NotFound` page: associate `<label>`s with their inputs, add `aria-label`s to
  placeholder-only filter/select controls, mark status/error notices with `role="status"`/`role="alert"`,
  set `autocomplete="off"` on secret-value inputs, wrap wide data tables in a horizontal-scroll container
  (new `.table-scroll` class) and move row-action flex layout off the `<td>` onto an inner element, and use
  an `<h1>` on the not-found page so `FocusOnNavigate` and the heading hierarchy work.

## [0.1.0-preview] - 2026-06-22

First published (pre-1.0 **preview**) release on nuget.org: the full v0.1 build (Slices 0–8) — software
credentials, server-side human vaults, tenancy/isolation, the embeddable Blazor UI, and the ops/compliance
hardening below. Published as a `-preview` prerelease because the security design has **not** yet been
externally reviewed — do not store real secrets yet (see SECURITY.md).

### Added

- Published as **NuGet packages** (`Am.Keyward.Core`, `Am.Keyward.Contracts`, `Am.Keyward.Infrastructure`,
  `Am.Keyward.Api`, `Am.Keyward.Ui.Blazor`) so a Blazor Web App can embed AM KEYWARD via `dotnet add package`;
  the RCL ships its static web assets (the scoped theme) and localization satellites inside the package, with
  SourceLink and symbol (`.snupkg`) packages. A tag-driven release workflow packs and pushes them to
  nuget.org.
- The RCL theme is now **self-applying**: the embedded-UI styling lives in a component-scoped
  `KeywardUi.razor(.css)` wrapper (its own `--kw-*` CSS variables, `::deep` for the page markup), so it is
  folded into the consuming app's standard `{Assembly}.styles.css` bundle automatically — a host needs **no**
  extra stylesheet link, just the Blazor styles bundle it already references. Scoped under `.keyward-ui` so
  it can never restyle the host's own buttons/inputs/tables; override the look via the `--kw-*` variables.
- `KeywardNav` component + `KeywardRoutes` constants: a reusable, localized, auth-aware navigation for the
  Keyward sections so a host never hardcodes Keyward's route strings. The reference shell's sidebar uses it.
- Slice 7 (part 6) — break-glass mechanism: dual-control emergency access to server-side material. A
  System Admin requests access to a scoped resource with a reason; a **different** System Admin must
  approve it (no self-approval, enforced in the domain) before it can be consumed once, within a validity
  window. Every transition is written both to the tamper-evident audit chain (`BreakGlass` action) and to
  an out-of-band, append-only **hash-chained file sink** (`IBreakGlassSink` / `FileBreakGlassSink`) that
  lives outside the database — so the DB admin whose access is recorded cannot rewrite their own trail
  (non-repudiation). New `BreakGlassGrant` aggregate + `IBreakGlassService` (request/approve/reject/consume),
  installation-global table (system-admin gated, not tenant-filtered), migration `BreakGlass`, and a
  `Keyward:BreakGlass` config section (`SinkFilePath`, `ValidityMinutes`).
- Slice 7 (part 5) — DSGVO crypto-shredding: audit entries now store an opaque, stable **pseudonym** for
  the actor instead of the user id. The actor's PII (display name, external id) lives in a new
  `AuditSubjects` table encrypted under a per-subject DEK (envelope, KEK-wrapped, AAD-bound to the
  pseudonym), via the new `IAuditSubjectDirectory` (find-or-create on append, admin read, erase). Erasure
  clears the ciphertext so the PII becomes irrecoverable, while the pseudonym stays in the immutable audit
  chain — the chain still verifies intact after a subject is erased. The directory is installation-global
  (a subject is stable across tenants, not tenant-filtered or under RLS) and holds only ciphertext.
  Migration `CryptoShredding`. (`AuditRequest.ActorPseudonymId` renamed to `ActorUserId` — the sink does
  the pseudonymizing.)
- Slice 7 (part 4) — ops hardening: telemetry redaction, backup/restore KEK-integrity job, and health
  monitoring. The `EncryptedValue` envelope now renders as `[REDACTED]` so it can never leak ciphertext,
  nonce, tag, wrapped DEK or KEK id into any log sink (Serilog or `Microsoft.Extensions.Logging` both call
  `ToString()` on a logged object). A new `IKekIntegrityVerifier` scans every stored envelope and reports
  any whose KEK id the provider can no longer resolve — the signal that a database was restored without its
  matching KEK store, or a KEK version was retired before its rows were re-wrapped (it checks id
  resolvability, no per-row unwrap); the `IKekProvider` port gained `CanResolve(kekId)` for the overlap
  window. A periodic `OpsMonitorBackgroundService` verifies KEK integrity, walks each tenant's audit hash
  chain, and counts tokens nearing expiry, logging anomalies and publishing an `OpsHealthSnapshot`. Two
  health checks — a live `kek-availability` wrap/unwrap probe and a cached `ops-monitor` reading — are
  exposed at `/health` (liveness) and `/health/ready` (readiness).
- Branding & multi-language UI: a new key-in-tile SVG icon is the favicon and the sidebar brand mark. The
  UI is now localizable in six languages — English (default), German (Swiss/Liechtenstein spelling),
  French, Italian, Spanish and Portuguese — using `IStringLocalizer` + `.resx` (a shared `SharedResource`),
  `RequestLocalization` with a culture cookie. The non-English translations are best-effort and meant to be
  refined by the community. The whole UI is translated — navigation, sign-in/registration, home, the header
  bar, and the full page bodies of the personal/team vaults workspace, software credentials and client
  tokens (labels, buttons, descriptions, table headers, placeholders and status messages), plus the
  not-found and error pages.
- In-app help: every page explains what its entity is and how to use it, in plain language. The personal
  and team vault intros, the software-credentials and client-tokens pages now carry fuller descriptions,
  and the credentials/tokens pages add a "how it works" note covering the end-to-end flow (deployed
  software reads secrets at runtime with a Bearer client token; rotate/revoke on leak; values change
  without an app redeploy). All help text is localized in the six UI languages.
- Top header bar: a full-width header above the content carries a language switcher (all six languages) and
  the signed-in user's name; clicking the name opens a menu with "View profile" and "Sign out". A new
  `/account/profile` page shows the account's e-mail and system-admin status. The language switcher and
  user menu moved out of the sidebar into this header.
- Software credentials UI — the `/secrets` page is now a list-first manager: it lists the project's secret
  keys (filterable), View shows each environment's current value (masked, with Reveal) and lets you set or
  change the value per environment, Add creates a key/value, and Delete… removes a secret via its detail.
  Backed by new `ListSecretsAsync` / `GetSecretAsync` / `DeleteSecretAsync` service methods.
- Client tokens — a token now has an editable name and a free-text note: issue with a note, edit the
  name/note inline (panel above the list), and the list shows the note and a status badge. (Migration
  `SoftwareClientTokenNote`.)
- Vaults UI refinements: every list (vaults, folders, items, and the client-token list) gains a filter
  box for longer lists; an item's detail / add / edit panel now appears above the list on the same page
  (the list stays visible); and deletion is never one-click — choosing “Delete…” on an item opens its
  detail with a Delete button there, and folder deletion is confirmed inline. The content area spans the
  full page width.
- Vaults UI — list-first workspace, split into separate **Personal vaults** (`/vaults/personal`) and
  **Team vaults** (`/vaults/team`) pages. Each lists vaults → select one → lists its folders and items;
  choosing View / Add / Edit / Delete on an item shows it with the matching actions. Login items have
  name / url / username / password / note fields (password masked, with reveal); other types a single
  value. Each vault can import a browser password CSV (Edge / Chrome). Team pages add sharing (grant a
  user Read / Write / Manage and see current shares). Every entity carries a short in-page explanation,
  and all pages now use the browser title "AM KEYWARD".
- Vaults — full CRUD + structured logins + import (service): items can be edited (a re-encrypted new
  version) and deleted; folders and vaults can be renamed and deleted (vault deletion also removes its
  access grants); a Login item's content is structured as url / username / password / note (JSON inside the
  encrypted value, shared by UI and importer via `LoginContent`); and logins can be bulk-imported from a
  browser password export (`ImportLoginsAsync`). `GetItemAsync` returns an item with its decrypted content
  for viewing/editing.
- Slice 7 (part 1) — ops hardening: an audit-chain verifier (`IAuditChainVerifier`) walks a tenant's
  hash chain in sequence order and recomputes each link, detecting a tampered entry, a broken previous-hash
  link, or a sequence gap; the chain hash moved to a shared helper so the writer and verifier cannot drift.
  Sign-in lockout is enabled (5 failed attempts → a 5-minute lockout) to blunt password brute-forcing.
- Slice 7 (part 2) — audit single-writer: the per-tenant audit sequence and chained hashes are now assigned
  at commit by a `SaveChanges` interceptor under a session-scoped SQL Server application lock, so concurrent
  appends (even across instances) cannot fork a tenant's chain or collide on its sequence — replacing the
  previous read-max-then-insert that could race.
- Slice 7 (part 3) — runtime migration safety-net: a background service periodically re-checks both
  contexts for pending migrations and applies them, so the app recovers if the database is
  swapped/restored under the running instance (the startup migration would otherwise be bypassed). EF
  serializes across instances via its migration lock; best-effort and configurable via the
  `DatabaseMigration` section (`Enabled`, `CheckIntervalSeconds`). The cleaner operational fix — recycle
  the app whenever the DB is swapped — still applies.
- Slice 6b (part 3) — tenant ("team") vaults + sharing: create a tenant-owned vault (the creator gets a
  Manage grant) and share it with other users at Read / Write / Manage via `AccessGrant`s; tenant vaults
  are reachable only through a grant. The central `IAuthorizationService` now evaluates vault grants, with
  tenant isolation (query filter + RLS) as the outer boundary — cross-tenant grants are forbidden. New
  `AccessGrants` table (under row-level security) + migration. The `/vaults` page gained a Team-vaults
  section (create, list, share with a user, view current shares). Group-based grants are deferred. Covered
  by a sharing test (creator Manage; grantee gets exactly the granted permission; non-grantee denied;
  another tenant cannot see the vault).
- Slice 6b (part 2) — My Vault UI + shell theme: a `/vaults` page to create personal vaults, add folders
  and typed items, and reveal an item's decrypted value on demand. The whole shell was restyled into a
  cohesive theme (dark sidebar, light content, cards/tables/badges/forms) with hand-written CSS variables
  — no Bootstrap/Tailwind dependency — inspired by the win-smtp-relay admin look. Home is now a real
  landing page, and the nav reflects sign-in state.
- Slice 6b (part 1) — personal human vaults: server-side envelope-encrypted vaults owned by a user
  (tenant-less), with folders and typed, versioned items (`IVaultService`: create vault/folder/item, read,
  list), server-authoritative on the current user. Vault tables carry a denormalized isolation boundary
  (`TenantId` for tenant vaults, `OwnerUserId` for personal vaults) enforced by the EF query filter AND
  extended SQL Server row-level security — a two-column predicate over `SESSION_CONTEXT('TenantId')` /
  `SESSION_CONTEXT('UserId')` (the connection interceptor now stamps `UserId` too). Current-user
  resolution is unified on an ambient context set at the host edge (an HTTP middleware and the Blazor
  circuit, from the authentication state). Tenant/group vaults, grant-based sharing and the vault UI follow.

- Slice 6a — admin sign-in and protected management API: the standalone reference shell now uses
  ASP.NET Core Identity (cookie auth) for human sign-in, kept in the shell so the libraries stay
  identity-agnostic (own `amkeyward_identity` schema and migration). The first registered account becomes
  the system administrator; sign-in maps to a domain `AppUser` just-in-time and stamps a `keyward:user_id`
  claim. The management API (create secrets, issue/rotate/revoke tokens) now requires a signed-in admin,
  and the Blazor pages are behind authorization with a redirect to sign-in. Added a `/tokens` management
  page (issue/rotate/revoke, token shown once) and sign-in/registration/sign-out.
- Slice 5 — software-client API authentication: per-(project, environment) Bearer tokens
  (`SoftwareClientToken`) so a deployed app reads only its own environment's secrets and a leaked token
  cannot reach another environment. Only a SHA-256 hash + a non-secret lookup prefix are stored; the
  plaintext is returned once. Tokens expire, rotate and revoke; a best-effort background service surfaces
  ones nearing expiry. A new `Keyward.SoftwareClient` authentication scheme resolves the (tenant, project,
  environment) scope from the token record (never the request) and sets the tenant scope
  server-authoritatively, so reads run under the query filter + row-level security. New token-authenticated
  client read API (`GET /keyward/api/v1/secrets` for the IConfiguration bulk load and `/secrets/{**key}`),
  per-token rate limiting, and management endpoints to issue/list/rotate/revoke tokens. The token table is
  installation-global (looked up by prefix before the tenant is known) and holds no secret material.
- Slice 4 — tenant isolation (defense in depth): every tenant-owned table carries a denormalized
  `TenantId`; an EF Core global query filter scopes all reads to the ambient `ICurrentTenant`; SQL Server
  **row-level security** (a schemabound predicate over `SESSION_CONTEXT('TenantId')`, applied by a
  connection interceptor) enforces the same boundary inside the database as a backstop; and a central
  `IAuthorizationService` resolves a resource's true owning tenant so a "right scope, foreign project"
  attempt is denied. The host edge sets the server-authoritative scope (API route, Blazor circuit) via
  `ITenantScopeSetter`. Two-login model documented (`amkeyward_app` runtime vs `amkeyward_migrator` DDL,
  `db/setup-logins.sql` + `docs/database-logins.md`). Covered by an adversarial cross-tenant test at the
  application layer, plus an RLS test that runs against the least-privilege login when configured.
- Initial solution skeleton (Slice 0): layered projects — `Am.Keyward.Core` (pure domain/application),
  `Am.Keyward.Infrastructure`, `Am.Keyward.Contracts`, `Am.Keyward.Api`, `Am.Keyward.Ui.Blazor` (RCL),
  `Am.Keyward.Ui.Blazor.App` (standalone reference shell), and `Am.Keyward.Tests`.
- `Directory.Build.props`, MIT `LICENSE`, `SECURITY.md`, end-user `docs/`, and GitHub Actions CI
  (build + test on .NET 10 / SQL Server).
- Slice 1 — core domain model (`Am.Keyward.Core`): aggregates (tenants, global users, tenant/group
  memberships; projects → runtime environments → software secrets → per-environment values →
  versions; vaults → folders → items → versions; access grants; audit entries), value objects
  (`EncryptedValue`, `SecretKey`, `EnvironmentName`, `GrantScope`) and ports. The domain is pure (no
  EF/ASP.NET/crypto references) and guarded by a NetArchTest architecture test.
- Slice 2 (crypto) — explicit envelope encryption (`Am.Keyward.Infrastructure`): AES-256-GCM per value
  with a fresh 256-bit data key, full-slot AAD binding (`Aad`), DEK wrapping via `IKekProvider`
  (`StaticKekProvider`, AES-256-GCM wrap — BCL primitive in lieu of RFC-3394 AES-KW; recorded in
  `EncryptedValue.WrapAlg`), DEK zeroed after use. On-disk format frozen as `FormatVersion = 1`.
  Verified by round-trip, tamper-detection, slot-substitution and wrong-KEK tests.
- Slice 2 (persistence) — EF Core 10 / **Microsoft SQL Server**: `KeywardDbContext` (default schema
  `amkeyward`, schema-scoped migrations history), value conversions for `EncryptedValue` / `SecretKey` /
  `EnvironmentName`, the Initial migration and a design-time factory.
- Slice 3 (walking skeleton, core) — software-credentials vertical: `ISoftwareSecretService` (Core
  application) with an EF-backed implementation (encrypt-and-store / read-and-decrypt, full-slot AAD), a
  minimal per-tenant hash-chained `DbAuditSink`, and the `AddKeyward` DI registration. Proven by an
  end-to-end integration test (DI → SQL Server → encrypt/store → read/decrypt; value encrypted at rest;
  operations audited).
- Slice 3 (walking skeleton, hosting) — `Am.Keyward.Api` (`MapKeywardApi`, versioned under
  `/keyward/api/v1`; unauthenticated for now — token auth lands in a later slice) and the standalone
  reference shell wired up: `AddKeyward`, startup migrate + demo tenant/project seed, a dev KEK loaded
  from a local key file outside the database, and a `/secrets` Blazor page. Verified end-to-end over
  HTTP against SQL Server (store → encrypted at rest → read).

### Changed

- The Keyward feature UI is **embeddable**: the routable pages plus the `VaultWorkspace` component, the
  `SharedResource` localizer and all `.resx`, and the `EdgePasswordCsv` importer live in the reusable RCL
  `Am.Keyward.Ui.Blazor`. The pages don't depend on the shell's demo seed or ASP.NET Identity: they read the
  actor from the `ICurrentUser` port and the active tenant/project from a host-supplied
  `IKeywardWorkspaceContext` seam (the reference shell implements it via `DemoWorkspaceContext`). A host
  embeds the pages by referencing the RCL, registering an `IKeywardWorkspaceContext`, and adding the RCL
  assembly to `MapRazorComponents<App>().AddAdditionalAssemblies(...)` and the router. The standalone shell
  keeps the host concerns (App/Routes, layout, account, home/not-found/error).
- The embedded feature pages sit under an **`/amkeyward` route prefix** (`/amkeyward/secrets`,
  `/amkeyward/vaults/personal`, `/amkeyward/vaults/team`, `/amkeyward/tokens`, `/amkeyward/vaults`) so they
  cannot collide with a host app's own routes — mirroring the `/keyward/api/v1` and
  `_content/Am.Keyward.Ui.Blazor/` namespaces. Links/navigation use the `KeywardRoutes` constants.

### Fixed

- Software-client tokens encoded their prefix/secret as Base64Url, whose alphabet includes the `_`
  separator; a token whose random secret contained `_` failed to parse and was rejected at authentication
  (intermittent). Token segments are now lowercase hex, so parsing is deterministic. Added a many-sample
  parse regression test.
- Storing a second per-environment value for an existing software secret failed with a 0-row
  `DbUpdateConcurrencyException`: because entity keys are app-assigned GUIDs, EF Core's graph state
  heuristic mis-marked the brand-new child as `Modified` (a 0-row `UPDATE`) instead of `Added`.
  New `SecretValue` / `SecretVersion` children are now marked `Added` explicitly. Covered by a
  regression test that stores the same key in two environments.
