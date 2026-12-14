# Emergency copy (KDBX)

The emergency copy is the way back to the passwords on the day Keyward is not there: the server is gone, the
database cannot be restored, or the key (KEK) is lost. It is a **KDBX 4 file** — the format of KeePass and
KeePassXC — encrypted with a **passphrase of its own**, not with Keyward's key. It opens on any computer with
KeePass or KeePassXC, without Keyward, its database or its key.

The copy complements the backup, it does not replace it: a database backup restores everything (history, audit,
rights, personal vaults) but needs the KEK; the emergency copy holds only today's passwords but needs nothing but the
passphrase.

## What is in a copy

| Part | In the copy | Not in the copy |
|---|---|---|
| Team vaults | every team vault of the tenant, the folder tree as groups, each entry with its current content | earlier versions, attachments, rights |
| Logins | title, user name, password, URL, note, 2FA key (`otp` field, KeePassXC shows the code) | — |
| Other entry types | secure note → note; every other type → password | — |
| Applications | one group per application and environment, one entry per key (title = key, password = value), a due rotation in the note | environments not configured (default: only **Production**) |
| Personal vaults | — | **never**: they belong to their owners |

A tenant admin does not need a grant on every vault: the copy is made for the organization. That is why only tenant
admins (and system admins) can make one, why every copy is recorded in the audit trail (`Export` of «Emergency
copy») and why every tenant admin gets a mail when a copy is downloaded.

## Download now

**Administration › Emergency copy** (`/amkeyward/emergency-copy`), tenant admins only.

1. Enter a passphrase of at least **20 characters** twice — or **Generate** one (six groups of five characters, no
   look-alikes such as 0/O or 1/l, about 175 bits).
2. Write it on paper. Keyward does **not** keep the passphrase of a download: without the paper the file is lost.
3. **Create and download.** The file is opened again with the passphrase before it is handed out, so a copy that
   does not open is never offered. Name: `keyward-<tenant>-<id>-<date>-<time>.kdbx`.
4. Open it once with KeePassXC to check it, then put the file and the sealed envelope with the passphrase in
   different places (e.g. a USB stick in the safe, the envelope with the management).

## Nightly copy

The server writes a copy every night to a directory — ideally a share on the NAS, apart from the database backup and
from the KEK. It is off until the operator turns it on (see the runbook, «Emergency copy»), and it writes nothing for
a tenant until a tenant admin has **stored a passphrase** on the same page.

- The stored passphrase is kept encrypted with Keyward's KEK. It is there so the job can run at night; write it on
  paper all the same — on the day you need the copy, Keyward and its key are gone.
- From the configured hour on (default 02:00, installation time zone), the job writes one copy per tenant and day; a
  server that was off at night catches up when it starts. The last 14 copies are kept (configurable), older ones are
  deleted. Each file is read back before it counts.
- A copy that worked is recorded in the audit trail as a system action; a copy that failed is recorded in the log and
  **mailed to every tenant admin**.
- A new passphrase applies to the next copy; older files keep the passphrase they were written with.
- **Remove passphrase** stops the nightly copies of the tenant.

The page shows whether the job is on, where it writes, which environments go in, whether a passphrase is stored (by
whom, when) and the latest copies (downloads and nightly files).

## Opening a copy

- **KeePassXC** (Windows, macOS, Linux) or **KeePass 2.x**: *Open database*, enter the passphrase. No key file.
- The KDF is AES-KDF with 2 million rounds (decision T2420 A): opening takes a moment, guessing takes far longer.
- An independent check without KeePass: Python with `pykeepass` reads the file
  (`PyKeePass("copy.kdbx", password="…")`); a wrong passphrase is refused.

## Probe twice a year

An untested copy is not a copy. The runbook («Emergency copy», restore probe) has the checklist: on a computer
without Keyward, open the latest nightly copy and a fresh download with the paper passphrase, compare a few entries
with Keyward, note the date.
