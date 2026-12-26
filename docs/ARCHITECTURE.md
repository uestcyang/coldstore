# ARCHITECTURE

## Pager (pager/)
- `ws` — CLI. `index` builds the page table from workspace roots (a workspace is a directory with a
  `HANDOFF.md`; products, caches and venvs are explicitly non-workspaces). `page plan/sync/alerts/
  eviction-blocks` drive the tier state machine. `lint` forwards to `handoff_lint.py`.
- `workspace_pager.py` — page table schema, policy loader (schema v2, watermark ordering enforced),
  state machine HOT→WARM→COLD→cloud_only, liveness cache with TTL, auto-pin rules, alert codes.
- `workspace_pager_maintenance.py` — bounded ticks: archive drain, pressure loop, semantic
  annotation, all with per-tick budgets from policy.
- `workspace_pager_cycle.py` — cycle bookkeeping so a crashed tick can be resumed.
- `workspace_page_gate.py` — admission: a job may not write a page that is being archived/evicted.
- `workspace_consistency.py` — snapshot/inspect a tree; refuses symlink roots, broad roots, partial lines.
- `workspace_archive_remote.py` — ssh-side snapshot for the other host.
- `handoff_lint.py` — the HANDOFF.md contract linter that `ws` shares its predicates with.
- `pager_db_backup.py` — read-only transactional SQL dump or SQLite online backup.

## Archive (archive/)
- `vault_v2_stream.py` — snapshot → tar → GPG AES256 symmetric → 1 GB shards → desktop-client stage
  dir → wait for the client's transmission.db to confirm → append ledger row. Single-writer locks.
- `vault_v2_versions.py` / `vault_v2_manifest.py` / `vault_v2_audit.py` — head pointers, per-root
  manifests, strict cloud audit (expected vs cached cloud blobs; zero tolerance).
- `logical_vault_v3.py` — sqlite logical vault over the shard ledger: objects, versions, events,
  stage/upload/decrypt with `key_path` injected (tests use a throwaway key).
- `cloud_asset_catalog.py` / `cloud_asset_find.py` — catalog of cloud assets with three-copy metadata.
- `cloud_asset_restore.py` verifies the selected parts, extracts into staging and
  publishes the restored tree on success.
- `cloud_asset_evict_once.py` handles v2 roots. `logical_vault_v3_evict.py` handles
  v3 tool batches using their own object and unit records.
- `cloud_asset_delete_gate.py` checks the source deletion preflight.
- `cloud_blob_gc.py`, `baidu_client_delete.py` — cloud-side GC, also gated.
- `workspace_archive.py`, `workspace_pool_migrate_remote.py` — remote snapshot/migration helpers.

## Archive evidence

**Ordinary roots (v2).** Match the asset and whole-root head to the current version.
The executor checks snapshot evidence, replicates the version manifest and checks
the delete preflight, path, handles and process references. It checks the version
and live snapshot again just before deletion. For metadata snapshots the digest
covers path, kind, mode, size and modification time. A content fingerprint calls
for reading file contents. Metadata equality alone cannot detect every content change.

**Logical batches (v3).** A current pager candidate must match one managed local
page. The executor checks the audited batch, expected units and bytes, cloud
confirmation of all objects, verified source records, pins and leases. It reruns
`verify-batch --require-cloud`, compares the full local tree with expected digests
and sizes, and checks path resolution and open handles. A dry run stops before
deletion. A separate deployment policy can require additional readback for a
specific batch. Preserve that requirement outside the generic executor and hold
the batch if the evidence is missing or tied to a different version.

**Recovery.** Preflight checks capacity and part availability. A real restore
validates each encrypted part's size and digest, verifies the decrypted stream,
waits for successful extraction and publishes the output tree. Capture the
selected version, expected and verified part counts, final result and comparison
against the intended manifest. Record whether the input was a fresh cloud
download or an existing local blob. A local restore alone cannot establish current
provider availability.

**Release.** For either path, confirm the source is absent, the matching catalog
entry is `cloud_only` and the page reports `local_present=0`. The v3 executor
also requires a single `COLD` page and confirmed catalog state. If deletion ran
but bookkeeping failed, inspect those facts before retrying anything. Count each
completed asset version once. Report logical bytes separately from the measured
change in free space, which can also reflect concurrent writes and shared blocks.

## Hosts
`host-a` (macOS) runs the desktop client and therefore every upload/download; `host-b` (Linux) holds
the managed pool and runs verification and eviction. Host identity is resolved by `platform.system()`
plus hostname folding; anything unknown lands in EXTERNAL and is never paged.
