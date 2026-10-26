# Trusted readers: application approvals and migration

With read protection in **Enforce + Allowlist**, applications need a matching
sensitive-read grant. A matching deny rule overrides that grant. Other controls,
including remote-session protection, can independently deny a read.

A verified publisher identifies who signed an executable; it does not authorize
every application that publisher signs to read sensitive data. The current agent
therefore does **not** grant sensitive reads from publisher-only, executable-name-only,
or directory-only allow rules. Removing an application from **Blocked applications**
removes its explicit deny; it does not create an approval.

## Approving an application in the console

Use **Trusted applications → Application identity** and supply:

| Field | Required value |
|---|---|
| Code-signing publisher | The verified signer's common name (CN) |
| Installed application path | The full executable path, or a specific installation directory |
| Executable name | Required for a directory path; optional for a full `.exe` path |

All supplied constraints must match the **same process image**. Separate publisher
and name rules do not combine into an application approval. Matching is
case-insensitive, and directory paths match at path-component boundaries.

For example, approve Edge only after verifying its actual installation and signer:

```json
{
  "publisher": "Microsoft Corporation",
  "path": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"
}
```

This is an example identity, not an automatic approval or a guarantee that the
path exists on an endpoint. Edge's executable name is `msedge.exe`.

On an endpoint, inspect the signature for the actual executable:

```powershell
$ApplicationPath = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$ApplicationSignature = Get-AuthenticodeSignature -LiteralPath $ApplicationPath
$ApplicationSignature.Status
$ApplicationSignature.SignerCertificate.Subject
```

Verify that the status is `Valid`, then use the subject's `CN` value as the
publisher. An unavailable or unverified signer cannot satisfy a publisher
constraint. Choose administrator-controlled installation directories and approve
only applications the deployment needs.

After saving, confirm the endpoint has synchronized the rule, close all processes
of the application, and reopen a sensitive test file. Compare with a clean file.
Check incident reasons if access still fails: another deny or remote policy may
apply. An application read approval does not by itself restrict uploads,
clipboard access, or other export channels.

## Database migration and existing installations

The management database must have
`024_application_reader_identity.sql` applied before it can store
`matchType: application`. Without it, the API may validate the identity but
PostgreSQL rejects the insert with `trusted_readers_match_type_check`.

The revised migration is **schema-only**: it adds `application` to the accepted
match types. It does not insert application approvals, delete existing rules, or
change group assignments. Apply it through the migration workflow, which records
the filename in `schema_migrations` in the same transaction.

Migration 015 historically seeded Microsoft publisher rules and the DLP install
directory. Those entries remain visible, but they do not grant sensitive reads
with the current agent. Curate explicit application identities through the
console; upgrading the schema does not approve Edge, Office, or other readers.

An earlier version of migration 024 replaced those starter entries with
application grants. Installations that already applied that version retain their
existing policies: the migration runner skips recorded filenames and the revised
file does not undo earlier changes. Review those approvals in the console.

Legacy **exact executable path** allow rules still grant sensitive reads without
requiring a publisher. This compatibility behavior does not extend to directory
or name-only rules. Review such entries carefully; the path must be protected
against executable replacement. Prefer the publisher-constrained application
identity for new signed-application approvals.

## Deny rules and deployment scope

Publisher, path, and executable-name matchers remain usable as deny rules. A
matching deny wins even when an application identity otherwise grants access.
For example, a deny for `msedge.exe` prevents the approved Edge identity from
granting sensitive reads. Name-based denies depend on the executable retaining
that name; they are not a substitute for application control.

Global rules apply to every endpoint group; group-specific rules apply to that
group. The endpoint's reader-authority policy determines whether local rules are
merged with central rules or only central rules are used. Review both the policy
and the effective approvals before enabling enforcement. Schema migration adds
no new approvals automatically.
