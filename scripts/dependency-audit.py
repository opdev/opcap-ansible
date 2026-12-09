#!/usr/bin/env python3
"""Audit certified-operator bundles for OLMv0 dependency-API reliance.

OLMv1 design (see operator-controller docs): there is no dependency
resolution API. In OLMv0, operators declared dependencies in their bundle
(metadata/dependencies.yaml) and OLM would resolve and install the required
packages (built by opm into the catalog's olm.package.required properties
and the CSV's olm.properties annotation). Multi-operator products relied on
this to pull in sub-operators automatically. OLMv1 has no equivalent, so
those products must manage their dependencies without OLM (for example: an
umbrella package, explicit member-of management, or runtime checks).

This script picks the latest applicable bundle per package and reports, per
package:
  - which dependencies the bundle declares:
      * olm.package - requires another package with a given version range
        (the multi-operator case; the operationally breaking one),
      * olm.gvk    - requires a GVK (API) to exist in the cluster
        (e.g. cert-manager APIs; not auto-installed by anyone in OLMv1),
  - how many of the OTHER audited packages depend on this one (dependents),
  - a verdict and a guidance-aligned action.

Verdicts:
  dependency-reliant    declares >=1 olm.package dependency. The operator
                        relies on the OLMv0 dependency API to resolve and
                        install sub-operators; it cannot be installed by
                        OLMv1 without an alternative dependency strategy.
  gvk-dependency-review declares olm.gvk dependencies but no olm.package
                        dependencies. Nothing auto-installs these in OLMv1;
                        the requirement must be satisfied out-of-band and/or
                        verified at runtime. Verify the contract.
  clean                 declares no dependencies.
  manual-review         bundle cannot be analyzed (missing/broken bundle or
                        unparsable metadata/dependencies.yaml).

Selection semantics match scripts/psa-olm0-audit.py: the source of truth is
the published FBC index image (default:
registry.redhat.io/redhat/certified-operator-index:v5.1); bundle content
comes from the repo checkout when present, otherwise the digest-pinned
bundle image is pulled with crane. With --all every bundle in the index is
audited; --exclude-index drops packages present in a higher index;
--skip-prerelease prefers the newest non-prerelease bundle. Shared helpers
are imported from psa-olm0-audit.py so the audits pick identical bundles.

Dependencies: python3, yq (https://mikefarah.gitbook.io/yq) and crane
(https://github.com/google/go-containerregistry) on PATH.
"""

import argparse
import glob
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util


def _load_psa_module():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "psa-olm0-audit.py")
    spec = importlib.util.spec_from_file_location("psa_olm0_audit", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_psa = _load_psa_module()
log = _psa.log
load_yaml_docs = _psa.load_yaml_docs
parse_version = _psa.parse_version


def parse_dependencies_file(path):
    """Parse metadata/dependencies.yaml. Returns (package_deps, gvk_deps, error)."""
    package_deps, gvk_deps = [], []
    try:
        docs = load_yaml_docs(path)
    except Exception as exc:  # noqa: BLE001
        return [], [], f"cannot parse {os.path.basename(path)}: {exc}"
    for doc in docs:
        for dep in (doc.get("dependencies") or []):
            if not isinstance(dep, dict):
                continue
            dep_type = dep.get("type")
            value = dep.get("value") if isinstance(dep.get("value"), dict) else {}
            if dep_type == "olm.package":
                name, rng = value.get("packageName"), value.get("version") or value.get("versionRange")
                if name:
                    package_deps.append(f"{name}{rng or ''}")
            elif dep_type == "olm.gvk":
                group, kind, version = value.get("group"), value.get("kind"), value.get("version")
                gvk_deps.append(f"{kind}.{group}/{version}" if group and kind else json.dumps(value, sort_keys=True))
    return package_deps, gvk_deps, None


def analyze_package(pkg_dir, version, bundle_image=None):
    """Analyze the operator bundle at pkg_dir for the given index version.

    pkg_dir is the bundle root (contains manifests/ and metadata/).
    Returns a list of analysis dicts (one entry).
    """
    results = [{"version": version, "is_pre": False, "suggested_namespace": None,
                "package_deps": [], "gvk_deps": [], "install_modes": [],
                "error": None, "csv_path": None}]
    entry = results[0]
    csvs = _psa.find_csvs(pkg_dir)
    if not csvs:
        entry["error"] = f"no *.clusterserviceversion.yaml in bundle ({bundle_image or pkg_dir})"
        return results
    csv_path = csvs[0]
    entry["csv_path"] = csv_path
    bundle_dir = os.path.dirname(os.path.dirname(csv_path))
    try:
        csv_doc = load_yaml_docs(csv_path)[0]
    except Exception as exc:  # noqa: BLE001
        entry["error"] = f"{os.path.basename(csv_path)}: {exc}"
        return results
    annotations = (csv_doc.get("metadata") or {}).get("annotations") or {}
    entry["suggested_namespace"] = annotations.get("operatorframework.io/suggested-namespace")
    for mode in (csv_doc.get("spec") or {}).get("installModes") or []:
        if isinstance(mode, dict) and mode.get("supported"):
            entry["install_modes"].append(str(mode.get("type")))
    dep_file = os.path.join(bundle_dir, "metadata", "dependencies.yaml")
    if os.path.isfile(dep_file):
        package_deps, gvk_deps, err = parse_dependencies_file(dep_file)
        if err:
            entry["error"] = err
        entry["package_deps"], entry["gvk_deps"] = package_deps, gvk_deps
    return results


def verdict_for(fa):
    if fa["error"]:
        return "manual-review", f"bundle could not be analyzed: {fa['error']}"
    if fa["package_deps"]:
        return ("dependency-reliant",
                f"declares {len(fa['package_deps'])} olm.package dependenc{'y' if len(fa['package_deps']) == 1 else 'ies'}: "
                f"{', '.join(fa['package_deps'])}; OLMv1 has no dependency resolution API, "
                f"so these must be provided out-of-band (umbrella install or runtime checks)")
    if fa["gvk_deps"]:
        return ("gvk-dependency-review",
                f"declares {len(fa['gvk_deps'])} olm.gvk dependenc{'y' if len(fa['gvk_deps']) == 1 else 'ies'}: "
                f"{', '.join(fa['gvk_deps'])}; nothing auto-installs these in OLMv1, "
                f"verify the cluster provides them or check at runtime")
    return "clean", "declares no dependencies"


def action_for(verdict):
    return {"dependency-reliant": "fix-dependency-management",
            "gvk-dependency-review": "review-gvk-dependencies",
            "clean": "none",
            "manual-review": "review"}.get(verdict, "review")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default="operators", help="operator bundle root (default: operators)")
    ap.add_argument("--out", default=None,
                    help="output TSV file, or - for stdout (default: dependency-audit.tsv, or dependency-audit-<tag>.tsv with --index)")
    ap.add_argument("--package", default=None, help="audit only this package")
    ap.add_argument("--index", default="registry.redhat.io/redhat/certified-operator-index:v5.1",
                    help="FBC index image to audit (default: %(default)s)")
    ap.add_argument("--all", action="store_true",
                    help="audit every bundle in the index, not just the defaultChannel head")
    ap.add_argument("--exclude-index", default=None,
                    help="comma-separated higher-versioned index images; packages present there are skipped")
    ap.add_argument("--cache", default=None,
                    help="cache directory for extracted index images and pulled bundles (default: <root>/.fbc-cache)")
    ap.add_argument("--refresh", action="store_true",
                    help="re-extract the index image even if cached (use after the tag moved)")
    ap.add_argument("--skip-prerelease", action=argparse.BooleanOptionalAction, default=True,
                    help="prefer the newest non-prerelease bundle per package (default: on)")
    args = ap.parse_args()

    if _psa.shutil.which("yq") is None:
        log("error: 'yq' not found on PATH (https://mikefarah.gitbook.io/yq).")
        return 2
    if args.root and not os.path.isdir(args.root):
        log(f"note: bundle root '{args.root}' not found; bundles will be pulled from the index")
        args.root = None
    if args.cache is None:
        args.cache = os.path.join(os.path.abspath(args.root or os.getcwd()), ".fbc-cache")

    try:
        items = _psa.select_index_bundles(args)
    except Exception as exc:  # noqa: BLE001
        log(f"error: cannot read index {args.index}: {exc}")
        return 2
    if args.package and not items:
        log(f"error: package '{args.package}' not found in index {args.index}")
        return 2

    if args.out is None:
        tag = args.index.rsplit(":", 1)[-1] if ":" in args.index else "index"
        args.out = f"dependency-audit-{tag}.tsv"

    # Pass 1: analyze every selected bundle from the index.
    analyses = {}
    for i, (pkg, version, bundle_name, bundle_image) in enumerate(items, 1):
        try:
            bundle_dir = _psa.ensure_bundle_dir(args.root, args.cache, pkg, version, bundle_image)
        except Exception as exc:  # noqa: BLE001
            analyses[(pkg, version)] = {"version": version, "is_pre": False,
                                        "suggested_namespace": None,
                                        "package_deps": [], "gvk_deps": [], "install_modes": [],
                                        "error": f"cannot fetch bundle {bundle_image}: {exc}",
                                        "csv_path": None}
            continue
        pkg_dir = bundle_dir
        for entry in analyze_package(pkg_dir, version, bundle_image=bundle_image):
            analyses[(pkg, version)] = entry
        if i % 25 == 0:
            log(f"... {i}/{len(items)} bundles")

    # Pass 2: compute how many audited packages declare a dependency on each package.
    dependents = Counter()
    for (pkg, _), fa in analyses.items():
        for dep in fa.get("package_deps", []):
            name = dep.split(">=", 1)[0].split(">", 1)[0].split("=", 1)[0].split("<", 1)[0].strip()
            if name:
                dependents[name] += 1

    header = ["package", "version", "prerelease", "suggested_namespace",
              "package_deps", "gvk_deps", "dependents", "install_modes",
              "verdict", "action", "reason"]
    rows = []
    counts = Counter()
    action_counts = Counter()
    # Preserve the ordering of the first pass; in repo mode there is one row per package.
    for key, fa in analyses.items():
        pkg = key[0]
        if fa["version"] is None:
            rows.append([pkg] + [""] * (len(header) - 4) +
                         ["manual-review", "review", fa["error"] or "no applicable bundle"])
            counts["manual-review"] += 1
            action_counts["review"] += 1
            continue
        verdict, reason = verdict_for(fa)
        action = action_for(verdict)
        counts[verdict] += 1
        action_counts[action] += 1
        rows.append([pkg, fa["version"], "1" if fa["is_pre"] else "0",
                     fa["suggested_namespace"] or "",
                     "; ".join(fa["package_deps"]),
                     "; ".join(fa["gvk_deps"]),
                     str(dependents.get(pkg, 0)),
                     ",".join(fa["install_modes"]),
                     verdict, action, reason])

    out = open(args.out, "w", encoding="utf-8") if args.out != "-" else sys.stdout
    try:
        out.write("\t".join(header) + "\n")
        for row in rows:
            clean = [cell.replace("\t", " ").replace("\n", " ") for cell in row]
            out.write("\t".join(clean) + "\n")
    finally:
        if out is not sys.stdout:
            out.close()

    log("verdicts: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
    log("actions:  " + ", ".join(f"{k}={v}" for k, v in sorted(action_counts.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
