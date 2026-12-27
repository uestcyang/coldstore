# Plan warm copies and restores by logical group

An application can have a workspace on one volume and indexes on another.
Give them one group so a reader of either member protects both. A group can
also require other groups. For example, a running app can protect a shared
toolchain without pinning every inactive app that uses it.

`archive/asset_group_plan.py` reads one local observation and one version store.
It emits at most one transfer suggestion and a separate list of groups to
review for eviction. It never opens asset contents, starts a transfer, writes
a ledger, or authorizes removal. It can be run independently of the pager.
Existing pager settings and eviction checks stay in effect.

## Try an offline example

Run these commands from the checkout. All inputs below are synthetic.

```sh
scratch=$(mktemp -d)
mkdir "$scratch/vault"
python3 - "$scratch/sample.json" <<'PY'
import json, sys, time
now = int(time.time())
sample = {
    "observed_at": now, "foreground_io": False, "protected_paths": ["/keep"],
    "volumes": {"pool": {"total_bytes": 100, "free_bytes": 60, "pressure": False}},
    "groups": {"sandbox": {"requires": [], "assets": {"demo": {
        "root": "/work/example", "volume": "pool", "last_business_use": now-8*86400,
        "local": True, "restore": False, "pinned": False, "busy": False,
        "transfer": "idle", "version": None, "snapshot_sha256": "a"*64
    }}}}
}
with open(sys.argv[1], "x") as out:
    json.dump(sample, out)
PY
python3 archive/asset_group_plan.py "$scratch/sample.json" --workspace "$scratch/vault"
```

The sample proposes a warm upload even with ample space. Change `busy` to
`True` in a new sample and the group stays local with no transfer. A warm copy
retains every local member. Neither uploading nor verifying a copy frees space.

## Provide a current observation

Use an application-owned exporter with a complete view of members, dependencies,
protection rules and in-flight work. Keep this file private. The command has
no way to discover omitted assets or to authenticate a fabricated observation.

* Use Unix seconds. Refresh the snapshot at least every five minutes before
  use. Set `last_business_use` from actual jobs, application reads, writes and
  active-use records. Exclude housekeeping scans and backup reads. Missing
  evidence protects the group. A member becomes eligible after seven full
  days with no business use and no open lease, process, pin or pending work.
  Never derive inactivity from file modification timestamps alone.
* Supply physical, canonical absolute roots resolved on the observed host.
  Include all configured pins in `protected_paths`. Include a protected child
  even if it has no catalog entry. A protected child blocks retiring its
  parent, and a protected parent covers all descendants. Protection propagates
  through `requires` to a fixed point. Use one observation per host.
* Use a stable volume ID for each filesystem. Start pressure below 15% free.
  Carry the returned `pressure` flags into the next observation for the same
  volumes. A pressured volume stays in that state until it reaches 25% free.
  The planner reviews a group only if every affected volume is under pressure.
  Measure actual space before and after a completed eviction on each volume.
* For a never-archived member set `version` to null and supply the actual
  immutable source snapshot digest. For a committed member supply its expected
  current version ID. Reconcile any changed or pending version first. The
  planner checks the root confirmation and uses `VersionStore.inventory()` to
  validate the version-bound part receipts, compressed manifest and totals.
  These local checks do not query current remote availability. Before any
  removal the existing executor must still check the live source against its
  snapshot, pins, handles, audit, paths and any stricter retention rules.

## Transfer and recovery

Mark foreground traffic in either direction with `foreground_io`. The planner
yields when the link is busy or unknown, or a transfer is already running or
uncertain. Otherwise a requested download takes priority over a warm upload.
Within a direction, a paused transfer goes first. Persist the returned
`operation_id` in the caller's existing transfer record. Set `transfer` to
`paused` and provide that same ID to resume. Changed roots, digests or versions
invalidate the checkpoint. Repeated plans can name the same operation, so
claim it under the existing executor lock and reconcile any uncertain result
before retrying. The planner cannot interrupt a running stream.

The v2 uploader reuses a confirmed part only when the root, part number,
plaintext length and digest match. Restart from the same frozen stream.
Retain the local source until the entire version commits and is verified.
For a restore, set `local` to false, `restore` to true and supply the expected
version. Check that the version is still current at execution. With the
restore utility and its ledgers in the same configured archive workspace, run

```sh
python3 cloud_asset_restore.py demo --download --output "$destination" --preflight-only
python3 cloud_asset_restore.py demo --download --output "$destination"
```

Use an approved empty destination with space for staging and the free-space
reserve. Compare the extracted contents to the expected snapshot before
returning them to the application. Keep a separate backup. See the
[v2 restore notes](../archive/VAULT_V2_RESTORE.md) for manual recovery.
