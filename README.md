# coldstore: Safe Cold Storage for AI Agent Workspaces

**Hot/warm/cold workspace tiering for multi-agent systems.** Coldstore helps keep local disks usable by moving inactive agent project directories into an encrypted cloud cold tier. Its core design is **proof-gated eviction**: refuse source deletion unless archive identity, cloud confirmation, snapshot consistency, and path/process safety checks all pass.

**Who it's for:** teams running many local AI agents, GPU hosts with limited storage, and developers who want auditable, fail-closed workspace eviction rather than a general-purpose backup utility. **Try it safely:** start with `python3 pager/ws page plan --json` to inspect proposed moves before enabling any destructive operations.

**Related project:** [DeepMemo](https://github.com/uestcyang/deepmemo) manages *persistent semantic memories and changing facts*; coldstore manages *workspace files and storage tiers*.

**Mobile companion:** [Phone Agent](https://github.com/uestcyang/phone-agent) provides a self-hosted Android client and durable transport for your native agent CLI. Pair a phone, submit tasks, reconnect and retrieve output files. It is an independent MIT-licensed core source release, not a required dependency of coldstore.

`coldstore` is the storage-tier control plane extracted from a two-host, multi-agent
production setup (a macOS control host + a Linux GPU/storage host). It answers one
question deterministically: **which directories may leave local disk, when, and what
evidence must exist before a single source byte is deleted.**

It is not a backup tool, not a sync tool, and not a cloud-drive client. It is a *pager*:
workspaces are pages, the local disk is RAM, a consumer cloud drive is swap, and every
transition is gated by fail-closed checks that were each added after a real incident
(see `docs/LESSONS.md`). The cloud adapter is one replaceable module; the parts with
identity are the page table, the liveness/eviction planner and the **proof-gated
eviction** chain that must pass before a single source byte is deleted.

```text
 ws (CLI)  ──index──▶  page table (sqlite)  ──plan──▶  HOT / WARM / COLD / PINNED
                              │                               │
                    liveness probe (find -newermt)      eviction candidates
                              │                               │
                     workspace_page_gate ◀── dispatcher ──▶ maintenance tick
                                                              │
                        archive layer: snapshot → GPG(AES256) → 1 GB shards
                        → desktop-client upload → cloud confirm (head + audit)
                        → compare live source with its recorded snapshot
                        → handle/path safety → only then delete source
```

## Two layers

| dir | what | runs on |
|---|---|---|
| `pager/` | `ws` CLI, page table, policy watermarks, liveness/consistency probes, eviction planner, maintenance ticks, HANDOFF lint, DB backup | both hosts |
| `archive/` | encrypted shard streamer, ledgers, versioned logical vault (sqlite), restore verifier, version-specific eviction checks, blob GC, delete gate | control host drives the desktop client; storage host runs verification |

The cloud transport is deliberately the vendor's **official desktop client driven over its
DevTools port** (`archive/baidu_client_download.py`). No cookies, no undocumented HTTP APIs,
no account keys in code. Swap that one module to target another provider.

## Guarantees the code enforces (not the docs)

- **Ordinary cloud confirmation.** The v2 executor checks the current cloud-confirmed
  whole-root version, its replicated manifest, audit and snapshot evidence, allowed path,
  open handles and processes. It compares the live tree with the recorded metadata or
  content fingerprint and rechecks the version and snapshot before removing the source.
  A partial upload or a head covering only selected files cannot authorize root removal.
- **Strict batches.** Logical Vault v3 additionally requires a fresh
  `verify-batch --require-cloud` verdict of `STRICT_AUDIT_PASS`, complete units and
  objects, no active unit lease or pin, and a full local comparison of file paths,
  sizes and digests. A strict audit alone gives no proof of a successful restore.
- **Restore policy.** The ordinary executors can proceed without an immediate download.
  If a particular batch requires extra readback or restore evidence, keep that batch
  local until its own checks pass. The public executors do not enforce external batch
  exceptions. Provider-side corruption can remain undetected until a later restore.
  Keep an independent backup for data you cannot afford to lose.
- **Empty evidence is refusal.** A probe that cannot run returns `None`, and `None` is never
  interpreted as "cold". ssh failure cannot manufacture cold evidence.
- **Pin lists only protect.** Config unreadable ⇒ empty pin list, never a widened one.
- **Policy is required.** No `workspace_pager_policy.json` ⇒ `REFUSE_PAGER_POLICY_UNREADABLE`, not defaults.
- **One grace clock.** `pressure_waiting()` and `eviction_candidates()` share it (a mismatch
  once hid a 79 GB asset for 18 h — LESSONS §3).

## Reading progress

| Evidence for the same version | What it establishes |
|---|---|
| Uploaded or cloud-confirmed parts | Transfer progress. The source can still be present. |
| `RESTORE_PREFLIGHT_PASS` | The planner checked the parts and disk budget. No restore has run. |
| `PLAINTEXT_STREAM_PASS` | One part passed its stream checks. Other parts or extraction can still fail. |
| `RESTORE_PASS` | All selected parts passed and the extracted tree was published. Compare its contents with the expected version before claiming a verified recovery. |
| `EVICT_PASS` with `source_deleted=true` | Local absence and catalog/page postconditions passed. The reported bytes describe the asset. Measure free space on the same filesystem before and after to assess actual capacity recovered. |

Record transfers, restores and completed evictions separately. After an interruption,
reconcile the original version, local path and ledgers before considering any retry.
See [archive evidence](docs/ARCHITECTURE.md#archive-evidence) for the individual checks.

## Plan across volumes

[Group related assets](docs/asset-groups.md) to protect shared dependencies
and active subdirectories. The optional read-only planner proposes warm
copies after seven idle days, prioritizes restores and tracks disk pressure
per volume. Try the offline example before supplying a real version store.

## Count files in the current archive

A keyword search may find the same path in several historical indexes. To count
one asset at its committed version, run the following read-only command.

```sh
python3 archive/vault_v2_versions.py inventory --workspace "$COLDSTORE_ARCHIVE_WS" --asset example
```

The command checks the head's part receipt, locates the version-specific search
manifest, verifies its compressed digest, then checks its members and totals.
It refuses conflicting bindings, duplicate paths or a changed head. It reports
file bytes, archive stream bytes and encrypted bytes separately. Use the restore
preflight for the actual space requirement, including staging and free-space reserves.

This check uses local metadata only. A successful result gives no evidence of
current remote availability or a completed restore and grants no eviction authority.

## Backing up pager state

Run `python3 pager/pager_db_backup.py` for a private SQL gzip containing `pages`,
`pager_meta` and `asset_file_sources` from one SQLite read transaction. Use `--full`
for a complete SQLite copy including the search index and committed WAL changes.
Both modes sync a private temporary file in the destination directory before atomic
replacement. A failed write, sync or rename leaves the previous backup available.

The dump contains private paths and is unencrypted. Keep it outside the repository.
Practice recovery on a separate database with the matching schema. Only restore trusted
SQL. Run `ws page sync` and check search coverage against the manifests. Unchanged
manifest fingerprints can skip reimport, so use a full copy when you need a complete
index immediately. A pager backup covers control data only.

## Quick start

```bash
mkdir -p ~/.coldstore/etc
cp config/workspace_pager_policy.example.json ~/.coldstore/etc/workspace_pager_policy.json
cp config/pager_paths.example.json           ~/.coldstore/pager_paths.json
cp config/archive.env.example                ~/.coldstore/archive.env && $EDITOR ~/.coldstore/archive.env
source ~/.coldstore/archive.env
python3 pager/ws index --rebuild        # build the page table
python3 pager/ws page plan --json       # what would move, and why not
python3 pager/ws page alerts            # machine-readable alert list for a dashboard/widget
```

Tests (no network, no cloud, no GPG key needed):

```bash
(cd pager   && python3 -m unittest discover -s . -p 'test_*.py')
(cd archive && python3 -m unittest discover -s . -p 'test_*.py')
python3 pager/ws selftest
```

## Configuration surface

Everything deployment-specific is external. See `config/`:

- `workspace_pager_policy.example.json` — watermarks, mounts, budgets (schema v2, validated on load).
- `pager_paths.example.json` — read-only engine roots and auto-pin roots.
- `archive.env.example` — `COLDSTORE_GPG_KEYFILE`, `COLDSTORE_CLOUD_BASE`, `COLDSTORE_REMOTE`, allowed eviction prefixes.

Resolution order is always `env var → ~/.coldstore/... → repo config/*.example`.

## Status

Extracted from a production system. Host names, users, project, engine and role names were
replaced deterministically (`host-a`/`host-b`, `agent-a..j`, `engine-a..e`); incident
narratives in comments are kept but anonymised (no dates, names or quotes). Release gates and
the privacy scanner are in `docs/privacy.md`; residual exposure is listed in
`PUBLIC_RELEASE_AUDIT.md`. See `AGENTS.md` if you are an agent operating this repo.
