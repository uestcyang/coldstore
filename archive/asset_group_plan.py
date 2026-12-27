#!/usr/bin/env python3
"""Read-only planning for groups of related assets on independent volumes."""
from __future__ import annotations

import argparse
import hashlib
import json
import time
from pathlib import Path, PurePosixPath

from vault_v2_versions import SHA256_RE, VersionRefused, VersionStore, canonical_json

WEEK = 7 * 24 * 60 * 60
MAX_SAMPLE_AGE = 300


def pressure(volume):
    """Use the prior observation in the 15–25 percent hysteresis band."""
    total, free, prior = volume["total_bytes"], volume["free_bytes"], volume["pressure"]
    if (type(total) is not int or type(free) is not int or type(prior) is not bool
            or not 0 <= free <= total or not total):
        raise ValueError("invalid volume sample")
    return 100 * free < total * (25 if prior else 15)


def checked_path(value):
    path = PurePosixPath(value)
    if (not path.is_absolute() or str(path) != value or path == PurePosixPath("/")
            or value.startswith("//") or ".." in path.parts or "\x00" in value):
        raise ValueError("expected a canonical absolute asset path")
    return path


def protected_groups(groups, pins, observed):
    """Propagate a hot member to its group, dependent roots and their ancestors."""
    blocked = set()
    roots = {}
    protected = {checked_path(path) for path in pins}
    for name, group in groups.items():
        deps = group["requires"]
        if not isinstance(deps, list) or not set(deps) <= groups.keys():
            raise ValueError("unknown dependency")
        if not group["assets"]:
            raise ValueError("empty asset group")
        for asset in group["assets"].values():
            path = checked_path(asset["root"])
            if path in roots:
                raise ValueError("duplicate root")
            roots[path] = name
            last = asset.get("last_business_use")
            if (type(last) is not int or not 0 < last <= observed - WEEK
                    or asset.get("busy") is not False or asset.get("pinned") is not False
                    or asset.get("local") is not True or asset.get("restore") is not False
                    or asset.get("transfer") not in ("idle", "paused")):
                blocked.add(name)
    # A pinned directory protects its descendants. A larger candidate containing
    # even one protected path is also ineligible, including across group boundaries.
    while True:
        before = len(blocked)
        protected.update(path for path, name in roots.items() if name in blocked)
        for path, name in roots.items():
            if any(p == path or p in path.parents or path in p.parents for p in protected):
                blocked.add(name)
        for name in tuple(blocked):
            blocked.update(groups[name]["requires"])
        if len(blocked) == before:
            return blocked


def proof(store, asset_id, asset):
    """Bind local evidence to one complete, committed root and version."""
    root, version = asset["root"], asset["version"]
    if store.pending_key(asset_id, root) in store.pending_doc()["pending"]:
        raise VersionRefused("unreconciled head")
    head = store.head(asset_id)
    if version is None and head is None:
        return None
    if (not head or head.get("root") != root or not isinstance(version, str)
            or not SHA256_RE.fullmatch(version) or head.get("version_id") != version):
        raise VersionRefused("head mismatch")
    store.root_confirmation(asset_id, root)
    inventory = store.inventory(asset_id)
    if (inventory["version_id"] != version or head != store.head(asset_id)
            or store.pending_key(asset_id, root) in store.pending_doc()["pending"]):
        raise VersionRefused("head changed")
    return inventory


def transfer(direction, key, asset, identity):
    operation = hashlib.sha256(canonical_json(
        [direction, key, asset["root"], identity])).hexdigest()
    resume = asset["transfer"] == "paused"
    if resume and asset.get("operation_id") != operation:
        raise VersionRefused("paused transfer does not match immutable input")
    return (direction, not resume, key, identity, operation)


def plan(snapshot, store, now):
    """Return advisory actions from one fresh observation. Never modify the vault."""
    observed = snapshot["observed_at"]
    if type(observed) is not int or not 0 <= now - observed <= MAX_SAMPLE_AGE:
        raise ValueError("stale or invalid observation")
    if not isinstance(snapshot["protected_paths"], list):
        raise ValueError("missing path protection information")
    pressure_by_volume = {k: pressure(v) for k, v in snapshot["volumes"].items()}
    groups = snapshot["groups"]
    blocked = protected_groups(groups, snapshot["protected_paths"], observed)
    seen, offers, reviews, holds = set(), [], [], {}
    transferring = False
    for name, group in sorted(groups.items()):
        checks = {}
        stage = []
        volumes = set()
        for key, asset in sorted(group["assets"].items()):
            if key in seen or not key or "/" in key:
                raise ValueError("invalid or repeated asset ID")
            seen.add(key)
            volume = asset["volume"]
            if volume not in pressure_by_volume:
                raise ValueError("missing volume")
            volumes.add(volume)
            if asset.get("transfer") not in ("idle", "paused"):
                transferring = True
            if asset.get("restore") is not True and name in blocked:
                continue
            try:
                evidence = proof(store, key, asset)
                if asset.get("restore") is True:
                    if evidence and asset.get("local") is False and asset.get("busy") is False:
                        offers.append(transfer("download", key, asset, evidence["version_id"]))
                    else:
                        holds[name] = "check restore target and version"
                elif evidence and asset["transfer"] == "idle":
                    checks[key] = evidence
                elif evidence:
                    holds[name] = "reconcile paused transfer"
                else:
                    digest = asset.get("snapshot_sha256")
                    if isinstance(digest, str) and SHA256_RE.fullmatch(digest):
                        stage.append(transfer("upload", key, asset, digest))
                    else:
                        holds[name] = "missing immutable snapshot"
            except (VersionRefused, OSError, ValueError, KeyError, TypeError):
                holds[name] = "reconcile archive evidence"
        if name in blocked:
            holds.setdefault(name, "protected, active or incomplete")
        elif name not in holds:
            offers.extend(stage)
            if not stage and all(pressure_by_volume[v] for v in volumes):
                reviews.append({"group": name, "inventories": checks})
    # Foreground work owns both directions. Give restores first choice, then
    # resume only the same immutable input. A plan is never a transfer receipt.
    next_transfer = None
    if not transferring and snapshot.get("foreground_io") is False and offers:
        direction, fresh, key, identity, operation = min(
            offers, key=lambda item: (item[0] != "download", item[1], item[2]))
        next_transfer = {"direction": direction, "asset_id": key, "identity": identity,
                         "operation_id": operation, "resume": not fresh}
    return {"pressure": pressure_by_volume, "next_transfer": next_transfer,
            "eviction_reviews": reviews, "holds": holds}


def unique_fields(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate field in observation")
    return obj


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    try:
        snapshot = json.loads(args.snapshot.read_text(encoding="utf-8"),
                              object_pairs_hook=unique_fields)
        if not args.workspace.is_dir():
            raise ValueError("missing vault workspace")
        result = plan(snapshot, VersionStore(args.workspace), int(time.time()))
    except (KeyError, TypeError, AttributeError, ValueError, OSError, VersionRefused) as exc:
        parser.error(f"invalid planning input ({type(exc).__name__})")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
