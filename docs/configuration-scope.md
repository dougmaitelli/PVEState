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
blocks the mirror import rather than changing the role. Pool creation, disk
operations, assignment of disk roles, and changes to recovery policy are out
of scope for adoption. Guest existence remains declared-only: only guests
declared in `guests.yml` are owned. Guest configuration
adoption uses the configured node, guest kind, and VMID together. A migrated
guest's configuration on another node cannot supply a mount, option, or hardware
patch. VM hardware adoption writes only changed guest fields, so you can select
it together with the VM's firewall policy. Removing a guest from `guests.yml`
after planning blocks its saved guest
and firewall adoption IDs; unrelated IDs remain selectable. Run `pves plan`
again to drop the stale IDs. Capturing extra guests does not offer to take
ownership of or delete them. Host services and unsafe guest creation/conversion
properties also remain declared-only.

For an existing VM disk, planning `discard: false` against `discard=on`
keeps the backing volume and other disk options and sets `discard=ignore`.
An omitted discard option is already off. For `zfspool` and `zfs` storage
registrations, an omitted `sparse` in verified `storage.cfg` means false:
adoption clears a stale `sparse: true` in `storage.yml`. A redacted value is
not an omission and blocks adoption of that registration.

`cluster.yml`'s optional `tag_colors` map is production-managed: capture reads
cluster options, adoption imports color overrides, and plans apply background
and optional text colors through `/cluster/options`. An omitted map leaves colors
unmanaged; an empty map clears the overrides. Other tag-style properties are
preserved. This does not change which tags are assigned to guests.
