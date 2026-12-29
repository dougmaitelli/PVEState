# PVE State

`pves` is a safety-focused, standalone Rust CLI for capturing, planning, and
applying explicitly owned Proxmox VE configuration. Environment configuration
lives in a separate repository; the binary contains no site-specific state.

## Install

Linux x86_64 and macOS:

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://raw.githubusercontent.com/dougmaitelli/pvestate/main/install.sh | sh
```

The installer downloads the latest GitHub Release, verifies its SHA-256
checksum, and installs `pves` in `/usr/local/bin`. If you don't have write
access there, set `PVESTATE_INSTALL_DIR` to a writable directory on your `PATH`
on the `sh` side of the pipe.

Rust users may also build from source:

```bash
cargo install --git https://github.com/dougmaitelli/pvestate
```

## Configuration repository

Create or select a separate environment repository:

CLI output uses `live` for the running PVE/PBS system, `captured` for the latest
snapshot under `observed/production`, and `local` for editable files under
`config/`.

```bash
pves init ./my-proxmox
export PVES_CONFIG_DIR="$PWD/my-proxmox"
```

`pves init` refuses to overwrite any scaffold file, including `.gitignore`.
To use an existing PVE State repository, set `PVES_CONFIG_DIR` without running `init`.
PVE State ignores `config/services.yml` and `config/required-secrets.yml` from
older repositories. You can keep them as personal notes or remove them.

The current Hades environment is stored separately at `/root/pveconf`.

```text
my-proxmox/
├── config/                 local editable YAML
├── observed/production/    sanitized, reviewable API snapshots and native exports
├── .runtime/               ignored raw observations and plans
├── .pves.env               ignored PVE State credentials and connection settings
└── .secrets/               ignored SSH material
```

## Workflow

```bash
pves capture
pves plan

# Edit config/*.yml and review the plan again.
pves plan

# Commit changes with normal Git commands in the configuration repository.
git diff
git add config observed
git commit -m "Describe the infrastructure change"

pves apply
pves validate
```

Every command also accepts `--config-dir PATH`.

High-level progress is shown by default. Use `-v` to show each operation and
`-vv` for additional diagnostic detail. Progress is written to stderr so JSON
output on stdout remains safe to pipe or redirect. For example, `pves capture`
shows its major stages, while `pves capture -v` also shows every API request,
native configuration read, and host probe. Interactive terminals show colored
spinners, live operation counts, elapsed times, and completion markers. CI,
redirected output, and `TERM=dumb` automatically use stable plain-text output;
terminal coloring also respects `NO_COLOR`.

Native `/etc/pve/firewall/*.fw` files are the authoritative firewall
representation for comparison, adoption, and apply. The PVE firewall API is
captured as supporting evidence, but is not mixed into mutation planning.
Options, aliases, IP sets, security groups, and ordered rules are modeled from
the native files. A plan is blocked if a captured file contains syntax that the
local model cannot reproduce without loss.

PVE State uses one canonical host for both API and SSH access:

```bash
PVE_HOST=pve.example.test
PVE_API_PORT=8006       # optional; default 8006
PVE_API_SCHEME=https    # optional; default https
PVE_SSH_PORT=22         # optional; default 22
PVE_SSH_USER=root       # optional; default root
```

Discovery and mutation use separate credentials, but both address `PVE_HOST`.

Environment values are loaded once into typed settings before a command runs.
Ports are parsed as integers, endpoints as URLs, TLS flags as booleans, domains
as a set, and file locations as paths. Credential pairs are validated together;
read-only roles do not require mutation credentials.

PBS API discovery runs as part of every capture and requires:

```bash
PBS_ENDPOINT=https://pbs.example.test:8007
PBS_API_TOKEN_ID=iac-auditor@pbs!discovery
PBS_API_TOKEN_SECRET=secret
PBS_VERIFY_TLS=true
# PBS_CA_FILE=/absolute/path/to/private-ca.pem
```

PBS mutations use a separate narrowly scoped identity through
`PBS_APPLY_API_TOKEN_ID` and `PBS_APPLY_API_TOKEN_SECRET`. Creating a missing S3
endpoint additionally resolves `PBS_APPLY_S3_ACCESS_KEY` and
`PBS_APPLY_S3_SECRET_KEY` at apply time; those values are never written to YAML
or plan files.

`pves capture` dynamically enumerates every PVE node, VM, and LXC. The private
PVE API snapshot includes guest configurations: CPU and memory, disks, NICs,
mount points, passthrough devices, snapshots, and guest firewall options/rules.
The tracked native guest files keep only basic identity and sizing fields.
Capture also records host and
cluster firewall configuration, DNS, storage, pools, HA state, and PVE backup
jobs (including guest selection).

The PBS snapshot includes datastore configuration and usage, S3 endpoint and
bucket settings, remotes, sync jobs, prune jobs, verification jobs, backup
groups, and snapshots. Sanitized stable snapshots are written to
`observed/production/api/`; detailed timestamped snapshots are written beneath
ignored `.runtime/`.
Tracked host directory evidence keeps the mount path, unit file and recognizable
filesystem UUID, not the raw mount source or options. The tracked `storage/fstab`
records targets and filesystem types for adoption; it is not a restore copy.
Tracked capture is evidence for reconciliation, not a backup of the original
configuration. **Comments are public configuration.** API comments and firewall
comments are captured verbatim without secret checks. Do not put credentials
in them. Ordinary descriptions and notes are retained; detected credentials,
guest environments, arbitrary scripts and credential-bearing URLs are withheld. Raw API
responses and host diagnostics stay in the private, ignored `.runtime/` directory.
Native exports are projections too, not raw backups: a redacted network or firewall
file cannot authorize an exact-file write or deletion. A `[REDACTED]` marker is not a value
to import. A withheld CT description or backup job notes template does not hide
an independently verified mount or job destination. Missing evidence for the field
being adopted still blocks the edit. Capture endpoints must not include userinfo, queries or fragments.

Recapture before sharing `observed/`. Recapturing does not scrub earlier commits,
clones or backups; if credentials were previously tracked, rotate them and review
the repository history separately.

Every capture writes a typed evidence manifest. A capture is `complete` only
when all required PVE API, PBS API, native SSH, and host SSH requests succeed.
The manifest records the exact sanitized artifact set, SHA-256 hashes, sizes,
source endpoints, and failures. Partial captures remain available for diagnosis,
but `plan` rejects partial, stale, missing, unexpected, or modified evidence.
Capture artifacts are assembled in a staging directory and promoted only after
every required source succeeds; a failed capture therefore leaves the last
complete `observed/production` snapshot intact.

`pves plan` reads only that verified captured snapshot; it does not contact PVE
or PBS. The capture ID is embedded in the signed plan, and `pves adopt` rejects
the plan if a newer or different capture is currently selected.
For network and firewall files, the safety check, diff, and pre-change hash use
the same verified bytes. A listed file that changes, cannot be read, or is not
UTF-8 stops planning; it is never treated as a missing file.
Regenerate production plans from schema 7 or earlier with a fresh `pves capture`
and `pves plan`; old approvals did not enforce the current redaction rules.

### Configuration scope

Loading and validating a configuration file does not by itself mean every field
is changed by `apply`. PVE State classifies configuration by workflow and by
its highest implemented management level. The levels are:

- `archived`: retained as evidence or inventory without reconciliation;
- `declared`: represented in typed local configuration;
- `planned`: compared and emitted as drift;
- `adoptable`: captured drift can be written into local configuration;
- `applicable`: guarded execution exists for the entry's named workflow.

The workflow classes remain:

- `production-managed`: compared with production and emitted into a guarded plan;
- `local-adoption`: writes verified captured fields to tracked YAML only;
- `recovery-only`: consumed only by replacement-host recovery or validation;
- `declared-only`: represented in desired state but not yet reconciled;
- `metadata`: descriptive repository or environment information.

The field-level source of truth is `scope::manifest()` in the tool. `pves schema`
publishes it as `management-scope.json`; the checked-in copy lives alongside the
JSON Schemas. PVE/PBS backup jobs, node firewalls, embedded guest firewall policies,
LXC bind mounts, and guest device removals are production-managed and applicable.
Remaining gaps, such as privileged/unprivileged LXC conversion, guest resource
creation/deletion, other storage topology, and host services, are not applicable.
Local adoption of storage inventory is separate from permission to change disks.

Guest ownership is intentionally conservative: only IDs declared in `guests.yml`
are reconciled. A declared guest missing from the capture blocks the plan because
creation is unsupported. `pves plan` lists newly discovered guests separately
from changes (`discovered_guests` in JSON). Discovery alone does not change
ownership. To start managing just one guest, review its configuration and
firewall together, then adopt its import ID:

```bash
pves adopt --preview lxc/123:import
pves adopt lxc/123:import
pves plan
```

Use `qemu/<id>:import` for VMs. `pves adopt --all` includes every eligible
new container and VM alongside other changes. Review **New guests** in
`pves adopt --preview --all` first. If the configuration or firewall is
incomplete, the catalog (`pves adopt --preview`) explains why the import
is blocked. An omitted startup order stays unset.

Firewall `source_port` and `destination_port` accept numbers such as `443`
and strings such as `"443"`, `"8000:8010"`, `"80,443"` or `"https"`.
Adoption writes single numeric ports as numbers and omits unset optional
fields in the values it writes. Existing `null` fields still load.

VM hardware is keyed by its Proxmox slot (`scsi0`, `efidisk0`, `net0`, `usb0`),
so non-contiguous and mixed-bus devices retain their identity. The former singular
`disk`/`efi` fields and list-based network/USB fields remain accepted when loading
older repositories and are normalized to the slot-keyed format when rewritten.
Normal disks absent from the local slot map are removed through the guarded guest
plan; unmodeled CD-ROM and cloud-init drives are preserved.

Cluster-wide tag color overrides are managed in `config/cluster.yml`:

```yaml
tag_colors:
  production:
    background: "008844"
    text: "ffffff"
  testing:
    background: "ffcc00"
```

Colors are quoted six-digit RGB hex strings without `#`. Omitting `text` lets
Proxmox choose a contrasting text color. Omit `tag_colors` to leave overrides
unmanaged; once present, the map owns all color overrides, so removing an entry
restores that tag's default color and `tag_colors: {}` clears all overrides.
Tag assignments on guests are independent of these cluster-wide colors.

Run `pves capture` again to collect `/cluster/options`, then `pves plan`.
`pves adopt --preview` includes `cluster:tag_colors`; adopting that ID imports
the captured overrides, including when colors are not yet locally managed.
Plans show captured and local tag-style values. Applying color changes requires
`cluster` in `PVES_APPLY_DOMAINS` and a PVE mutation identity with `Sys.Modify`
on `/`. Other tag-style options, including shape and ordering, are preserved.

Human-readable plan diffs display tag names with their background and text colors:
captured tags use captured overrides, and local tags use local overrides (or the
captured palette when overrides are unmanaged). Tags without overrides use
Proxmox's generated colors. Color-map diffs also color each tag name while keeping
the hex values visible. Plain-text and JSON output remain free of styling.

### Safety model

`apply` requires a plan less than 30 minutes old, an exact plan SHA, an exact
target, explicitly approved domains, and separate mutation credentials. Guest
deletion/replacement, disk shrinking, and implicit storage moves are not modeled.
Proxmox config digests and remote file hashes reject concurrent changes.
Disk growth requires a known, positive whole-GiB starting size. Sizes that
cannot be represented exactly are blocked, not rounded. Immediately before
resizing, apply reads the guest config with its PVE mutation identity. It stops
if the slot's volume ID or size differs from the approved plan, and submits
the read's config digest with the resize to guard against a subsequent change.
The mutation identity therefore needs read access to the active guest config.
Apply waits for the PVE resize task to finish before reporting success.
Network files are not activated unless `PVES_APPLY_NETWORK_NOW=YES`.
Plans and capture evidence more than two minutes in the future are rejected to
allow minor clock skew without permitting future-dated freshness bypasses.

Every authorized apply attempt creates `.runtime/apply-<id>.json` and updates
`.runtime/apply-latest.json` before initializing mutation clients. Operations
are durably journaled as `pending`, `running`, `applied`, or `failed` after each
transition. A partial failure preserves earlier successes, the current error,
later pending work, timestamps, targets, and the confirmed plan digest. Journal
files are published with write, flush, filesystem sync, and rename; apply errors
always report the attempt-specific journal path.

The runtime directory is created with owner-only `0700` permissions and runtime
artifacts with `0600` permissions on Unix. Commands reject a symlinked runtime
directory, artifacts that are not regular files, ownership mismatches, and any
group- or world-accessible runtime permissions.

Recovery plans pin both `restore.target.expected_hostname` and
`restore.target.expected_host_key_sha256`. The fingerprint may be omitted from
configuration used for normal capture and planning, but its absence blocks every
recovery mutation. Before any recovery mutation, `pves`
verifies the selected key from the recovery `known_hosts` file and checks the
hostname reported by the authenticated machine. A replacement may intentionally
reuse production DNS or IP addresses; safety depends on the signed replacement
host-key pin rather than an address-based override.

Recovery approval also pins the parsed `restore`, `guests`, `storage`, `network`,
`cluster`, and `node` configuration. If any of those documents changes in value,
every recovery stage stops before SSH. Run `pves recover plan TARGET` again and
confirm the new SHA. Comments and formatting alone do not invalidate approval.
The PBS bootstrap VMID must not appear in `restore_order`: bootstrap provisions
that guest, and restore refuses to overwrite it. `recover plan` reports the
conflicting VMID before any stage can run. Plans from recovery schema 3 or
earlier must be regenerated and confirmed.
PVE bootstrap, PBS bootstrap, and guest restore each check every required host
mount on the verified replacement host before making changes. This applies to
standalone stages and is repeated between stages of `recover all`. An ordinary
directory or an autofs trigger alone does not count as a mounted filesystem.

```bash
export PVES_ENABLE_PRODUCTION_APPLY=YES
export PVES_CONFIRM_PLAN_SHA='<sha from .runtime/production-plan.json>'
export PVES_APPLY_TARGET='https://pve.example:8006'
export PVES_APPLY_DOMAINS='guests,firewall,dns,backup,pbs'
pves apply
```

## Commands

- `init PATH`: scaffold an environment repository.
- `format`: compact existing local YAML. Use `--preview` to see counts per file
  without writing anything.
- `capture`: refresh the captured snapshot of live API and native configuration.
- `plan`: compare local configuration with live state, create a deterministic
  guarded plan, and show what applying it would do (**Captured → Local**).
  Use `-v` for API endpoints and native file diffs, or `--json` for the
  complete machine-readable plan envelope.
- `adopt`: preview captured values or copy them into the local configuration
  by ID or with `--all`.
- `apply`: execute exactly the confirmed local-to-live plan; removals are
  generated only from explicit local absence or `absent_*` identifiers.
- `validate`: run the read-only probes declared in `config/recovery-checks.yml`.
- `recover ACTION TARGET`: grouped disaster-recovery interface.
- `schema`: emit `repository.schema.json` for `pves.yml` and a separate
  `<name>.schema.json` for each `config/<name>.yml`.

For validation, use `command: {type: pve-version}` to query the API version or
`command: {type: guest-status, kind: qemu, vmid: 201}` to query one guest
(`kind` is `qemu` or `lxc`). Guest status checks that the guest exists, not
that it is running. Split a legacy compound status command into one probe per guest.

A string `command:` is a custom shell script, even if it looks read-only.
Default `validate` rejects the **entire check list before SSH** if it contains
one. After reviewing every script, an operator can explicitly run
`pves validate --allow-custom-commands`. This is not sandboxed: scripts can
change the host with the privileges of `PVE_SSH_USER` (default `root`).

To clean up existing files independently of adoption:

```bash
pves --config-dir ./environment format --preview
pves --config-dir ./environment format
```

`format` needs no credentials, capture, or plan. It removes unset optional
fields from `pves.yml` and the configuration documents, and writes quoted
single firewall ports such as `'443'` as numbers. It keeps comments, port
ranges, lists, service names, leading zeros, and `null` archive entries in
`restore.yml`. It rejects duplicate mapping keys and checks that the edited
files load with exactly the same configuration before publishing any changes.
Run `format` again on the same repository to recover an interrupted formatting
operation. Successful formatting removes its temporary copies of the YAML.

Preview values that can be adopted from the latest verified capture and plan:

```bash
pves --config-dir ./environment adopt --preview
pves --config-dir ./environment adopt --preview --json
pves --config-dir ./environment adopt --preview pve/backup-example:storage storage/pbs-v2:registration
pves --config-dir ./environment adopt lxc/106:mp0.backed_up_by_pve
pves --config-dir ./environment adopt --preview --all
pves --config-dir ./environment adopt --all
```

`adopt --preview` shows how your YAML would change (**Local → Captured**),
the reverse of `plan`. `+` adds, `-` removes, `~` updates and `!` flags
a problem. Firewall changes show rule positions and public settings such as
inbound and outbound policies. Network changes identify the interface and
address family for each directive. Suggested commands keep your `--config-dir`,
including an explicit `.` that overrides `PVES_CONFIG_DIR`.
Use `-v` to see the underlying YAML patches with sensitive values masked.
Set `NO_COLOR=1` to disable terminal colors.

**For scripts:** use `adopt --preview --json` for the JSON array previously
printed by default. This works for both the catalog and selected IDs.
`--json` requires `--preview` and never authorizes publication.
Warnings for selected IDs go to stderr, even if validation fails.

Candidate IDs are positional arguments; use IDs from the current preview.
With no IDs, `--preview` evaluates each candidate independently against the
same per-document YAML baseline. Edits made during preview are picked up on
the next run. A `standalone_error` explains why an edit cannot be published alone; for
example, a backup job may need its storage registration in the same selection.
Supply the IDs together (or use `--preview --all`) to check the exact selection.
This runs the same conflict, patch, and repository validation as adoption
without publishing YAML or an adoption journal. The human preview shows
the affected files and the command to adopt that selection. With `--json`, the array
contains only the selected candidates, in execution order, with no-op edits omitted.
`patches` lists semantic YAML changes, not production API operations. Each
entry gives the document, path, scope, action, and before/after values. An
absent side is omitted. Paths use mapping keys, sequence indices, or a storage
registration selector such as `{"name":"pbs","type":"pbs"}`. A selector at
the end of an `add` path appends only if the name is absent. A whole-resource
edit can import more than the field named in the ID.
For `remove-matching`, the path names the sequence, not an index. A
`match_by` of `"value"` removes all entries equal to `before`. A selector
such as `{"field":"path"}` locates one entry by `before.path`; adoption also
checks the full original entry before removing it. Selected removals can be
replayed in either order without shifting later targets.
Sensitive values and free-form options are masked in the preview. If adoption
cannot parse repository YAML, it reports the file and, when available, the line
and column without quoting the input. Structural edits may reformat YAML;
review the repository diff and re-run `pves plan`.
Before writing any file, adoption checks the selected edits together against
the same local rules as `plan`, including guest bridge references, NIC
uniqueness, and conflicting present/absent job declarations.

* LXC network changes are imported as a `netN` map under `networks`. A lone
  `net1` stays `net1`; re-planning does not create `net0` or delete `net1`.
  Existing lists still load by position (`net0`, `net1`, …) and need no migration.
* LXC mount points are imported by slot, e.g. `mount_points.mp1`. Existing
  managed volumes retain `volume`, `size`, `target`, and `backed_up_by_pve`.
  Mount drift has its own candidate even when CPU or other guest settings
  also differ. Selecting either does not adopt the other.
  For a managed options map, select `lxc/<id>:options.<key>` to adopt one
  option, e.g. `:options.tags`. Proxmox's read-only `meta` identity stays in
  the capture and is never managed. Before options are managed, `:options`
  imports the map explicitly.
  Generic LXC `options` cannot supply request controls such as `delete` or
  `revert`, mount slots, or unused volumes. Applying a bind edit requires the
  matching verified capture and guest config digest.
  Legacy bind lists still load. Volume allocation and changes to managed
  attachments are not part of this workflow.
* If an LXC root disk grew on the same storage, `lxc/<id>:rootfs.size_gb`
  imports only its new size. A plan never shrinks the disk.
* Retired PBS jobs and stores are separate from live-only imports. Select one
  datastore for `pbs.datastore`; importing it replaces that singleton. A shared
  bucket is not evidence of a rename. Other jobs stay untouched unless selected.
  After a replacement, the retired store's candidate is blocked even if you
  reuse the old plan: it cannot remove the newly declared store.
  Reversing an `absent_prune`, `absent_verify`, or `absent_sync` declaration
  imports the whole job. If the captured job has an unsupported field (for
  example `keep-weekly`), preview names the field without exposing its value;
  the job and its absence marker are left untouched.
* PVE storage registrations can be imported alongside backup jobs. The catalog
  warns when a job needs a registration; selected preview checks the actual
  combination and still warns about omitted registration fields. Storage
  `nodes` lists and `prune_backups` retention settings are local imports, not
  changes to production or PBS prune jobs.
  A new or changed job target must be declared before or in the same adoption;
  an unchanged reference to externally managed storage does not block other edits.
  Registration edits follow the unique name across YAML reordering and require
  the same storage type. If a target file changes after patching, publication
  stops; rerun the preview against the edited YAML.
  Finish an interrupted adoption before upgrading: unfinished version-1
  adoption journals need manual recovery rather than an unchecked replay.
  `adopt --preview` never applies the changes it previews. It can first finish
  or roll back an interrupted adoption. `adopt` reports that recovery separately
  on stderr, including when `--json` is used. Both an immediate rollback after
  a failed adoption and a resumed rollback report how many files were restored
  and list any independently modified files they preserved.
  Before replaying an interrupted adoption, even for `adopt --preview`, pves
  checks the journal, transaction directory, staged updates, originals and any
  pending replacements. On Unix these must belong to the invoking user and
  grant no group or other access. If a legacy staging directory is permissive,
  stop and verify its contents against trusted copies before restoring permissions
  or recovering manually. A failed trust check leaves tracked YAML untouched.
  Adoption holds a repository lock from configuration load through the final
  journal write. A competing command that needs the same lock exits with
  `repository is busy`; retry after the first command finishes. The OS releases
  the lock if the process dies, so the next opener can recover. Do not delete
  `.runtime/adopt.lock`: its presence alone does not indicate a running command.
* A healthy two-device ZFS mirror requires verified, distinct physical member
  identities. Retiring a `/mnt/pve` requirement requires verified absence from
  the PVE directory, systemd mount/automount, fstab and active mount inventories.
  The verified `pve/storage.cfg` must also rule out a registration on this node.
  A withheld password is not a mount reference. A withheld path or a legacy
  capture with an unlabeled redacted definition can still block retirement;
  run a fresh capture rather than editing the evidence.
  An offline or disabled NFS, CIFS or CephFS store still counts, including at
  its default `/mnt/pve/<storage-id>` path. An unknown plugin or unresolved
  mount path blocks retirement rather than removing the recovery requirement.
  An idle child of an active autofs mount is not evidence of retirement.
  Recapture before retiring mounts if the inventory lists paths without filesystem types.
  A stopped mount or attached disk alone proves nothing. Review dependent
  recovery declarations separately.

`--all` excludes blocked candidates and refuses conflicting writes; use explicit
IDs when a choice is required. Adoption never runs `apply`.

## Development

The local quality gate follows the same format/lint/test pattern as `/root/ada`:

```bash
make check
make build
```

CI runs `rustfmt`, Clippy with warnings denied, tests, and release builds on
Linux, macOS, and Windows. Pushing a `v*` tag creates checksummed GitHub Release
archives consumed by `install.sh`.

Command logic depends on `PveClient`, `PbsClient`, and `RemoteHost` capabilities,
not concrete HTTP or SSH implementations. `main` is the composition root that
constructs real clients from typed settings. Tests inject in-memory clients to
exercise request generation, discovery, and partial failures without network or
production access.

Safety-critical plumbing is shared across commands: plan envelopes use one
signing and integrity-verification implementation, apply and recovery use one
authorization policy engine, remote commands use one shell-quoting and file
verification module, and plans and execution journals use durable atomic writes.

## Security

Never commit `.pves.env`, `.secrets`, raw runtime observations, API tokens, private
keys, application secrets, or PBS S3 credentials. Use a read-only discovery
identity and a distinct, narrowly scoped mutation identity.

## License

MIT
