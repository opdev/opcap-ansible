#!/usr/bin/env python3
"""Audit certified-operator bundles for OLMv1 install-mode readiness.

OLMv1 design philosophy (see operator-controller "Cluster Extensions" docs):
  - All operators are ClusterExtensions; their APIs are global.
  - The standard install mode in OLMv1 is AllNamespaces.
  - The SingleNamespace / OwnNamespace install modes are NOT carried forward.
  - OLMv1 does not do cluster-role aggregation for provided APIs in
    AllNamespaces mode (no automatic admin/edit/view rules), so operators
    whose users relied on OLMv0 creating those aggregated ClusterRoles need to
    ship their own aggregate-labeled ClusterRoles or rely on cluster admins
    doing so.

This script picks the latest applicable bundle per package and reports, per
package:
  - which installModes the bundle supports (missing entry == unsupported),
  - whether it supports AllNamespaces (mandatory in OLMv1),
  - how many APIs it provides (owned CRDs, and CRD manifests shipped as context)
    and whether it ships aggregate-labeled ClusterRoles,
  - a verdict and a guidance-aligned action.

Verdicts:
  mode-reliant      bundle does NOT support AllNamespaces. The operator was
                    designed namespace-scoped; OLMv1 runs everything as
                    AllNamespaces, so the bundle must change (or the operator
                    must be revalidated) before it can be installed.
  aggregation-review  supports AllNamespaces but provides APIs without
                    shipping aggregate-labeled ClusterRoles. In OLMv0, OLM
                    generated aggregated admin/edit/view ClusterRoles for
                    provided APIs; OLMv1 does not, so users lose default
                    access to those APIs unless they are re-created (shipped
                    by the extension or created by a cluster admin). Verify
                    whether users are expected to get default access.
  clean             supports AllNamespaces and provides no APIs, or ships
                    aggregate-labeled ClusterRoles for them.
  manual-review     bundle cannot be analyzed (missing/broken bundle).

Why SingleNamespace/OwnNamespace matter no longer (kept from guidance):
  - Multi-instance installs: OLMv1 does not support multiple installations of
    the same operator in a cluster; Single/OwnNamespace mode cannot help.
  - Cluster role aggregation concern: OLMv0's AllNamespaces installed
    aggregated admin/edit/view roles on provided APIs, opening them to all
    users; OLMv1 does not aggregate, so that side effect is gone.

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

INSTALL_MODES = ("OwnNamespace", "SingleNamespace", "MultiNamespace", "AllNamespaces")


def crd_manifests(bundle_dir):
    count = 0
    for mf in glob.glob(os.path.join(bundle_dir, "*.yaml")):
        try:
            docs = load_yaml_docs(mf)
        except Exception:  # noqa: BLE001 - informational only
            continue
        for doc in docs:
            if isinstance(doc, dict) and doc.get("kind") == "CustomResourceDefinition":
                count += 1
    return count


def aggregate_labeled_roles(bundle_dir):
    """Count ClusterRole docs in bundle manifests carrying an aggregate-to-* label."""
    count = 0
    for mf in glob.glob(os.path.join(bundle_dir, "*.yaml")):
        if mf.endswith((".clusterserviceversion.yaml", ".clusterserviceversion.yml")):
            continue
        try:
            docs = load_yaml_docs(mf)
        except Exception as exc:  # noqa: BLE001 - count and continue
            log(f"warning: cannot parse {mf}: {exc}")
            continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") != "ClusterRole":
                continue
            labels = ((doc.get("metadata") or {}).get("labels") or {})
            if any(str(k).startswith("rbac.authorization.k8s.io/aggregate-to-") for k in labels):
                count += 1
    return count


def analyze_csv(csv_doc, bundle_dir):
    result = {
        "install_modes": [],
        "owned_crds": 0,
        "webhooks": 0,
        "namespace_perm_rules": 0,
        "cluster_perm_rules": 0,
        "aggregate_roles": 0,
        "crd_manifests": 0,
        "suggested_namespace": None,
        "error": None,
    }
    meta = csv_doc.get("metadata") or {}
    annotations = meta.get("annotations") or {}
    result["suggested_namespace"] = annotations.get("operatorframework.io/suggested-namespace")

    spec = csv_doc.get("spec") or {}
    for mode in spec.get("installModes") or []:
        if isinstance(mode, dict) and mode.get("supported"):
            result["install_modes"].append(str(mode.get("type")))

    owned = ((spec.get("customresourcedefinitions") or {}).get("owned") or [])
    result["owned_crds"] = len(owned)
    result["webhooks"] = len(spec.get("webhookDefinitions") or [])

    install = (spec.get("install") or {}).get("spec") or {}
    for key in ("permissions", "clusterPermissions"):
        target = "namespace_perm_rules" if key == "permissions" else "cluster_perm_rules"
        for perm in install.get(key) or []:
            result[target] += len(perm.get("rules") or [])

    result["aggregate_roles"] = aggregate_labeled_roles(bundle_dir)
    result["crd_manifests"] = crd_manifests(bundle_dir)
    return result


def verdict_for(fa):
    if fa["error"]:
        return "manual-review", f"bundle could not be analyzed: {fa['error']}"
    modes = set(fa["install_modes"])
    if "AllNamespaces" not in modes:
        supported = ",".join(sorted(modes)) if modes else "none"
        return ("mode-reliant",
                f"bundle does not support AllNamespaces (supports: {supported}); "
                f"OLMv1 provides only AllNamespaces, so the bundle or operator must change before OLMv1")
    if fa["owned_crds"] > 0 and fa["aggregate_roles"] == 0:
        return ("aggregation-review",
                f"provides {fa['owned_crds']} API(s); ships no aggregate-labeled ClusterRoles. "
                f"OLMv0 auto-generated aggregated admin/edit/view roles for provided APIs; OLMv1 does not. "
                f"Verify users get API access some other way")
    return "clean", "supports AllNamespaces; no provided APIs or ships aggregate-labeled ClusterRoles"


def action_for(verdict):
    return {"mode-reliant": "fix-install-mode",
            "aggregation-review": "review-aggregation",
            "clean": "none",
            "manual-review": "review"}.get(verdict, "review")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default="operators", help="operator bundle root (default: operators)")
    ap.add_argument("--out", default=None,
                    help="output TSV file, or - for stdout (default: install-mode-audit.tsv, or install-mode-audit-<tag>.tsv with --index)")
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
    ap.add_argument("--skip-prerelease", action="store_true",
                    help="prefer the newest non-prerelease bundle per package")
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
        args.out = f"install-mode-audit-{tag}.tsv"

    header = ["package", "version", "prerelease", "suggested_namespace",
              "install_modes", "owned_crds", "crd_manifests", "webhooks",
              "namespace_perm_rules", "cluster_perm_rules", "aggregate_roles",
              "verdict", "action", "reason"]
    rows = []
    counts = Counter()
    action_counts = Counter()
    for i, (pkg, version, bundle_name, bundle_image) in enumerate(items, 1):
        try:
            bundle_dir = _psa.ensure_bundle_dir(args.root, args.cache, pkg, version, bundle_image)
        except Exception as exc:  # noqa: BLE001
            rows.append([pkg, version] + [""] * (len(header) - 10) +
                         ["manual-review", "review", f"cannot fetch bundle {bundle_image}: {exc}"])
            counts["manual-review"] += 1
            action_counts["review"] += 1
            continue
        csvs = _psa.find_csvs(bundle_dir)
        if not csvs:
            rows.append([pkg, version] + [""] * (len(header) - 10) +
                         ["manual-review", "review",
                          f"no *.clusterserviceversion.yaml in bundle {bundle_name} ({bundle_image})"])
            counts["manual-review"] += 1
            action_counts["review"] += 1
            continue
        csv_path = csvs[0]
        try:
            docs = load_yaml_docs(csv_path)
            csv_doc = docs[0] if docs else {}
            fa = analyze_csv(csv_doc, os.path.dirname(csv_path))
        except Exception as exc:  # noqa: BLE001 - keep auditing, flag for review
            fa = {"install_modes": [], "owned_crds": 0, "crd_manifests": 0, "webhooks": 0,
                  "namespace_perm_rules": 0, "cluster_perm_rules": 0, "aggregate_roles": 0,
                  "suggested_namespace": None, "error": f"{os.path.basename(csv_path)}: {exc}"}
        verdict, reason = verdict_for(fa)
        action = action_for(verdict)
        counts[verdict] += 1
        action_counts[action] += 1
        _, is_pre = parse_version(version)
        rows.append([pkg, version, "1" if is_pre else "0",
                     fa["suggested_namespace"] or "",
                     ",".join(fa["install_modes"]), str(fa["owned_crds"]), str(fa["crd_manifests"]), str(fa["webhooks"]),
                     str(fa["namespace_perm_rules"]), str(fa["cluster_perm_rules"]), str(fa["aggregate_roles"]),
                     verdict, action, reason])
        if i % 25 == 0:
            log(f"... {i}/{len(items)} bundles")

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
