# Configuration management scope

A document being accepted by PVE State means its structure is valid. It does
not necessarily mean every field is reconciled against production.

The authoritative, machine-readable field registry is generated at
`schemas/management-scope.json` by `pves schema`. Each entry has both a workflow
class and a management level. Levels state the highest lifecycle capability
implemented for that entry:

| Level | Meaning |
| --- | --- |
| `archived` | Retained as capture evidence or inventory; reconciliation is not promised. |
| `declared` | Represented in typed local configuration but not reconciled. |
| `planned` | Compared and emitted as drift, but not adoptable or applicable. |
| `adoptable` | Captured drift can update local configuration, but cannot be applied. |
| `applicable` | Guarded execution exists in the entry's workflow. |

Workflow classes describe where that behavior belongs:

| Class | Meaning |
| --- | --- |
| `production-managed` | Compared with live production and emitted into a guarded apply plan. |
| `local-adoption` | Verified live state may be imported into tracked YAML. No production executor. |
| `recovery-only` | Used by disaster recovery, restoration, or operational validation. |
| `validation-only` | Used by `validate`: typed read-only probes by default; trusted custom shell requires explicit opt-in. |
| `declared-only` | Valid desired configuration that is not currently reconciled. |
| `metadata` | Descriptive inventory or tool compatibility information. |

The direction matters. Earlier scope policy required any new reconciliation of
declared-only fields to implement production planning and apply. That would grant
disk or storage mutation authority merely to import inventory. `local-adoption`
is a separate workflow, capped at `adoptable`: a new import does **not** authorize
a production mutation. Promotion to `production-managed` still requires guarded
planning, execution, and convergence tests.

Capabilities require sufficient verified evidence. Withheld credentials or
free-form settings are not YAML values, and a redacted inventory cannot prove
that a resource is absent. `adopt --preview` can therefore block an individual
resource even when its fields are normally adoptable. Never substitute a
redaction marker into local configuration to make a plan converge.

`storage.yml` registrations and retired mount requirements, the mirror shape
and retired mount paths in `node.yml`, and existing managed LXC mount volumes
have local adoption paths. A matching pool name or storage registration does
not override an explicit non-ZFS `filesystem` on a topology role: preview
blocks the mirror import rather than changing the role. A verified two-device
mirror changes `zfs_single_device` to `zfs_mirror`; an already matching mirror
needs no edit. Pool creation, disk operations, assignment of disk roles, and
changes to recovery policy are out of scope for adoption. Only guests declared
in `guests.yml` are owned. Guest configuration adoption uses the configured
node, guest kind, and VMID together. A migrated
guest's configuration on another node cannot supply a mount, option, or hardware
patch. For an LXC, a withheld description does not block importing its `mpN`
slots. Recognized device passthrough and confinement settings are retained
as inventory, not managed as guest options. Raw device mounts require manual
review before changing host binds. Capture classifies other raw LXC directives
before withholding their values.
A verified classification of unrelated directives allows mount adoption; a
known mount directive, an include with unknown contents, or unclassified
evidence does not prove the slot is absent. Recapture if an older snapshot
contains only a redaction marker. This applies to local adoption, not guest updates.
VM hardware adoption writes only changed guest fields, so you can select
it together with the VM's firewall policy. Removing a guest from `guests.yml`
after planning blocks its saved guest
and firewall adoption IDs; unrelated IDs remain selectable. Run `pves plan`
again to drop the stale IDs. Guests discovered on the configured node can be
imported by ID (`lxc/<id>:import` or `qemu/<id>:import`) or together with
other eligible changes using `pves adopt --all`. Each import adds a local
declaration with its firewall; it never creates or deletes a guest.
Guest ownership is not inferred from backup job membership.

For a managed LXC `options` map, the adoption ID names the option being edited,
not the PVE request control used to express drift. The read-only `meta`
property is excluded even if previously adopted. User tags remain manageable.

API and firewall comments are public, including in previews. Capture does
not check their contents for credentials. Keep secrets out of comments.
Previously redacted files need a fresh capture before reconciliation.

For an existing VM disk, planning `discard: false` against `discard=on`
keeps the backing volume and other disk options and sets `discard=ignore`.
An omitted discard option is already off. For `zfspool` and `zfs` storage
registrations, an omitted `sparse` in verified `storage.cfg` means false:
adoption clears a stale `sparse: true` in `storage.yml`. A withheld flag is
not an omission: leave it unchanged, even when other fields can be imported.

A registration's `nodes` list restricts where it is available. Its
`prune_backups` mapping describes **PVE storage retention**, not a PBS prune
job (for example, `prune_backups: {keep_last: 3, keep_weekly: 4}`). Adoption
imports the complete restriction or policy, never just the options it can
decode. Verified absence removes a stale local property. A withheld or
unrepresentable value leaves the existing property alone and blocks importing
a new registration that would otherwise lose that restriction.

A PVE backup job's visible `storage` can be adopted on its own when its notes
template is withheld. If the destination registration is new, declare it first
or select its import in the same adoption. A new registration needs a
representable backend identity: for PBS, both `server` and `datastore` must
be visible. A backend whose required fields cannot be represented is not
imported as a new registration. A keyed, withheld credential in `storage.cfg`
does not hide stanza identities; an unlabeled redaction from an
older capture may hide a stanza and cannot prove absence. Recapture in that
case. Retiring a mount also requires ruling out overlapping registration
paths, even for disabled stores or when an option could override the path.

`cluster.yml`'s optional `tag_colors` map is production-managed: capture reads
cluster options, adoption imports color overrides, and plans apply background
and optional text colors through `/cluster/options`. An omitted map leaves colors
unmanaged; an empty map clears the overrides. Other tag-style properties are
preserved. This does not change which tags are assigned to guests.
