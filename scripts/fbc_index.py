#!/usr/bin/env python3
"""Read a registry.redhat.io FBC index image and expose its catalog metadata.

This is the shared ingestion path for the audit scripts in this repository.
Instead of reading per-release snapshots from catalogs/<release>/<pkg>/,
it reads the published index image (registry.redhat.io/redhat/
certified-operator-index:<tag>), which is the union of everything
actually shipped in that release.

The image layout is a standard FBC image served by "opm serve /configs":

  configs/<package>/catalog.json
    - olm.package       (defaultChannel, icon, ...)
    - olm.channel       (name, entries[])
    - olm.bundle        (bundle name, image (digest-pinned), properties)

Functions
---------
  load_index(image, cache_dir)   -> dict[pkg -> info]
  select_bundles(index, skip_prerelease, all_bundles)
  ensure_bundle_dir(root_dir, index, pkg, bundle_name, cache_dir)

`ensure_bundle_dir` returns the repository checkout path operators/<pkg>/<version>
when it exists (fast path, no network), otherwise it pulls the digest-pinned
bundle image with `crane export` and unpacks it into cache_dir/bundles/.

Dependencies: python3 and the `crane` binary (https://github.com/google/go-containerregistry).
"""

import json
import os
import re
import shutil
import subprocess
import sys


def log(msg):
    print(msg, file=sys.stderr)


def _run(cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True)


def _digest_of(image):
    out = _run(["crane", "digest", image]).stdout.strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", out):
        raise RuntimeError(f"unexpected digest for {image}: {out!r}")
    return out


def _safe_name(image):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", image)


def load_index(image, cache_dir, force=False):
    """Extract and parse the index image. Returns {pkg: info}.

    info = {
        "default_channel": str,
        "channels": {channel_name: [bundle_name, ...]},
        "bundles": {bundle_name: {"image": ref, "version": str, "skip_range": str|None}},
    }
    Cached under cache_dir/<image-tag>/{digest, configs/}.
    """
    if shutil.which("crane") is None:
        raise RuntimeError("'crane' not found on PATH (https://github.com/google/go-containerregistry)")

    cache_root = os.path.join(cache_dir, _safe_name(image))
    digest_file = os.path.join(cache_root, "digest")
    configs_dir = os.path.join(cache_root, "configs")

    # Resolve current digest for cache invalidation (unless forced refresh).
    digest = _digest_of(image)
    if not force and os.path.isfile(digest_file):
        with open(digest_file) as fh:
            if fh.read().strip() == digest and os.path.isdir(configs_dir):
                return _parse_configs(configs_dir)

    log(f"caching {image} ({digest[:15]}) in {cache_root}")
    os.makedirs(cache_root, exist_ok=True)
    subprocess.run(["rm", "-rf", configs_dir], check=True)
    subprocess.run(
        f"crane export {image} --platform linux/amd64 | tar x -C {cache_root} configs",
        shell=True, check=True,
    )
    with open(digest_file, "w") as fh:
        fh.write(digest + "\n")
    return _parse_configs(configs_dir)


def _parse_configs(configs_dir):
    decoder = json.JSONDecoder()
    index = {}
    for pkg_file in sorted(os.listdir(configs_dir)):
        catalog = os.path.join(configs_dir, pkg_file, "catalog.json")
        if not os.path.isfile(catalog):
            continue
        raw = open(catalog, encoding="utf-8").read()
        objects = []
        idx = 0
        while idx < len(raw):
            while idx < len(raw) and raw[idx] in " \n\r\t":
                idx += 1
            if idx >= len(raw):
                break
            obj, idx = decoder.raw_decode(raw, idx)
            objects.append(obj)
        pkg_obj = next((o for o in objects if o.get("schema") == "olm.package"), None)
        bundle_objects = [o for o in objects if o.get("schema") == "olm.bundle"]
        channels = {
            o.get("name"): [e.get("name") for e in (o.get("entries") or [])]
            for o in objects if o.get("schema") == "olm.channel"
        }
        bundles = {}
        for b in bundle_objects:
            name = b.get("name")
            props = {p.get("type"): p.get("value") for p in (b.get("properties") or []) if isinstance(p, dict)}
            csv_meta = props.get("olm.csv.metadata") or {}
            version = (props.get("olm.package") or {}).get("version")
            if not version:
                # fallback: name is usually "<pkg>.v<version>"
                m = re.match(r"^[^.]+\.v?(.+)$", name or "")
                version = m.group(1) if m else name
            skip_range = None
            for p in (b.get("properties") or []):
                if isinstance(p, dict) and p.get("type") == "olm.package.skipRange":
                    skip_range = p.get("value")
            bundles[name] = {
                "image": b.get("image"),
                "version": str(version),
                "skip_range": skip_range,
            }
        pkg_name = (pkg_obj or {}).get("name") or pkg_file
        index[pkg_name] = {
            "default_channel": (pkg_obj or {}).get("defaultChannel"),
            "channels": channels,
            "bundles": bundles,
        }
    return index


_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-+].+)?$")


def parse_version(v):
    """Tolerant semver key; mirrors scripts/psa-olm0-audit.py::parse_version."""
    s = (v or "").strip()
    if s.startswith(("v", "V")):
        s = s[1:]
    s = s.split("+", 1)[0]
    core, sep, pre = s.partition("-")
    parts = []
    for piece in core.split("."):
        if not piece:
            parts.append(0)
        elif piece.isdigit():
            parts.append(int(piece))
        else:
            m = re.match(r"^(\d+)([A-Za-z].*)$", piece)
            parts.append(int(m.group(1)) if m else 0)
    while len(parts) < 3:
        parts.append(0)
    pre_parts = []
    if sep:
        for ident in pre.split("."):
            pre_parts.append((0, int(ident), "") if ident.isdigit() else (1, 0, ident))
    return (tuple(parts), 1 if not sep else 0, tuple(pre_parts))


def select_bundles(index, skip_prerelease=True, all_bundles=False):
    """Yield (pkg, version, bundle_name, image) tuples.

    Default: the newest bundle in the package's defaultChannel
    (falls back to the newest bundle across all channels when that channel
    is missing/empty). With all_bundles=True, every bundle in the index is
    yielded.
    """
    items = []
    for pkg, info in index.items():
        bundles = info["bundles"] or {}
        if not bundles:
            continue
        if all_bundles:
            chosen = list(bundles.items())
        else:
            channel = info.get("default_channel")
            names = (info.get("channels") or {}).get(channel or "") or []
            if not names:
                names = list(bundles)
            candidates = [name for name in names if name in bundles] or list(bundles)
            def _key(name):
                return parse_version((bundles[name] or {}).get("version") or name)
            chosen = [(max(candidates, key=_key), bundles[max(candidates, key=_key)])]
        if skip_prerelease and not all_bundles:
            rel = [(n, b) for n, b in chosen if not _is_prerelease((b or {}).get("version") or n)]
            if rel:
                chosen = rel[:1]
        for bundle_name, b in chosen:
            items.append((pkg, b["version"], bundle_name, b["image"]))
    items.sort(key=lambda item: parse_version(item[1]), reverse=False)
    items.sort(key=lambda item: item[0])
    return items


def _is_prerelease(version):
    s = (version or "").lstrip("vV").split("+", 1)[0]
    core, sep, _ = s.partition("-")
    return bool(sep)


def ensure_bundle_dir(root_dir, cache_dir, pkg, version, image):
    """Return the bundle directory (manifests/, metadata/) for pkg@version.

    Uses the repo checkout when present (root_dir/<operators>/<pkg>/<version>);
    otherwise pulls the digest-pinned bundle image with crane.
    Pass root_dir=None to always pull from the index.
    """
    if root_dir:
        repo_dir = os.path.join(root_dir, "operators", pkg, version)
        if os.path.isdir(os.path.join(repo_dir, "manifests")):
            return repo_dir
    dest = os.path.join(cache_dir, "bundles", pkg, version)
    manifests = os.path.join(dest, "manifests")
    if os.path.isdir(manifests):
        return dest
    os.makedirs(dest, exist_ok=True)
    log(f"pulling bundle {pkg}:{version} ({image})")
    subprocess.run(
        f"crane export {image} --platform linux/amd64 | tar x -C {dest}",
        shell=True, check=True,
    )
    return dest


def _main():
    import argparse

    ap = argparse.ArgumentParser(description="Inspect a certified-operator index image.")
    ap.add_argument("--image", default="registry.redhat.io/redhat/certified-operator-index:v5.1")
    ap.add_argument("--cache", default=None, help="cache dir (default: <cwd>/.fbc-cache)")
    ap.add_argument("--package", default=None)
    ap.add_argument("--all", action="store_true", help="list every bundle, not just the defaultChannel head")
    ap.add_argument("--json", action="store_true",
                    help="print a JSON object {\"packages\": [...]} (for playbook enumeration); implies default selection")
    args = ap.parse_args()

    cache = args.cache or os.path.join(os.getcwd(), ".fbc-cache")
    index = load_index(args.image, cache)
    if args.json:
        print(json.dumps({"packages": sorted(index)}))
        return

    if args.package:
        index = {args.package: index[args.package]} if args.package in index else {}
    print("package\tversion\tbundle\timage")
    for pkg, version, bundle_name, image in select_bundles(index, skip_prerelease=True, all_bundles=args.all):
        print(f"{pkg}\t{version}\t{bundle_name}\t{image}")


if __name__ == "__main__":
    _main()
