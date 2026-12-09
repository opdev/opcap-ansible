#!/usr/bin/env python3
"""Audit certified-operator bundles for reliance on OLMv0 PSA negotiation.

Source of truth is the published FBC index image (for example
registry.redhat.io/redhat/certified-operator-index:v5.1), which contains
every package the registry actually serves. The bundle content is taken
from the repository checkout when present, otherwise the digest-pinned
bundle image is pulled with crane. Reports, per package:

  - the minimum Pod Security Admission (PSA) level required by the pods
    that OLMv0 installs (CSV install.spec.deployments),
  - the SCC 'use' grants the bundle requests (permissions and
    clusterPermissions), mapped to the PSA level the
    SCC-to-PSA conversion in openshift/cluster-policy-controller derives,
  - a verdict: reliant / clean / elevated-unnecessary / manual-review.

Background (why this is a marker for OLMv0):
  openshift/operator-framework-olm ships a CSV namespace labeler plug-in
  (OLM-2695). On CSV create/update it sets
  security.openshift.io/scc.podSecurityLabelSync=true on the CSV's namespace
  if that namespace is openshift-* prefixed and not payload-managed. The
  cluster-policy-controller then sets the namespace's pod-security labels to
  the most permissive level derived from the SCCs the namespace's service
  accounts may use. OLMv1 has no CSV informer, so this negotiation does not
  happen there. A bundle whose pods need more than the default enforce level
  and whose SCC grants cover that need is admitted today because of this
  mechanism.

Scope notes:
  - Operand pods (for example from alm-examples) run in namespaces that
    OLMv0 never labels. They are counted and reported but do not change the
    verdict.
  - Custom/unknown SCCs cannot be mapped statically; they go to the
    manual-review bucket.
  - Other YAML files in the bundle are not applied by OLMv0 and are skipped
    unless --scan-bundle-docs is given.

OLMv1 declaration model (operator-controller, "Managed Namespaces" draft):
  For registry+v1 bundles in managed mode, the ONLY way a bundle pins PSA
  labels on the managed namespace is the
  operatorframework.io/suggested-namespace-template annotation; labels it
  carries with metadata.labels are applied to the managed namespace and
  restored on drift. operatorframework.io/suggested-namespace (plain string)
  cannot carry labels. CSV metadata.labels with pod-security.kubernetes.io/*
  are NOT read by OLMv0 or by the OLMv1 managed-namespace controller; they
  are reported as informational only.
  The script therefore emits a separate `action` column:
    declare-psa      reliant on SCC-derived labels, no sufficient declaration
    fix-declaration  declaration exists but does not cover the pod requirement
    verify           declaration covers the requirement; check at runtime
    review           manual-review bucket
    none             clean / elevated-unnecessary

Dependencies: python3 and yq (https://mikefarah.gitbook.io/yq) on PATH.
"""

import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fbc_index import load_index, select_bundles, ensure_bundle_dir

PSA_ORDER = {"restricted": 0, "baseline": 1, "privileged": 2}

# Baseline allows this set of capabilities (v1.0). Anything else is privileged.
BASELINE_CAPS = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL",
    "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID",
    "SYS_CHROOT",
}

# Built-in OpenShift SCCs mapped to the PSA level derived from their fields
# (see openshift/cluster-policy-controller pkg/psalabelsyncer/scctopsamapping.go).
SCC_LEVEL = {
    # restricted: enforce non-root / same guarantees
    "restricted": "restricted",
    "restricted-v2": "restricted",
    "restricted-v3": "restricted",
    "nonroot": "restricted",
    "nonroot-v2": "restricted",
    "nested-container": "restricted",
    # baseline: any UID allowed, hardened otherwise
    "anyuid": "baseline",
    "anyuid-v2": "baseline",
    # privileged: host access or all features
    "privileged": "privileged",
    "privileged-v2": "privileged",
    "node-exporter": "privileged",
    "hostaccess": "privileged",
    "hostnetwork": "privileged",
    "hostnetwork-v2": "privileged",
    "hostmount-anyuid": "privileged",
}

INSTALL_KINDS = ("deployments",)
WORKLOAD_KINDS = {
    "pod", "deployment", "daemonset", "statefulset", "replicaset",
    "replicationcontroller", "job", "cronjob", "deploymentconfig",
}


def log(msg):
    print(msg, file=sys.stderr)


def load_yaml_docs(path):
    """Parse a YAML file into a list of documents via yq -> JSON."""
    proc = subprocess.run(
        ["yq", "-o=json", "eval-all", ".", path],
        capture_output=True, text=True, timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "yq failed")
    out = proc.stdout.strip()
    if not out:
        return []
    docs = json.loads(out)
    if isinstance(docs, dict):
        docs = [docs]
    return [d for d in docs if isinstance(d, dict)]


def parse_version(name):
    """Tolerant semver key. Returns (key_tuple, is_prerelease)."""
    s = name.strip()
    if s.startswith("v") or s.startswith("V"):
        s = s[1:]
    s = s.split("+", 1)[0]  # build metadata: ignored for precedence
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
    # Release (no prerelease) outranks prerelease.
    return (tuple(parts), 1 if not sep else 0, tuple(pre_parts)), bool(sep)


def find_csvs(bundle_dir):
    return [
        p for p in glob.glob(os.path.join(bundle_dir, "**", "manifests", "*"), recursive=True)
        if p.lower().endswith((".clusterserviceversion.yaml", ".clusterserviceversion.yml"))
    ]


def select_index_bundles(args):
    """Resolve the index image(s) and return [(pkg, version, bundle_name, bundle_image)].

    The index image is the source of truth for what ships in the release.
    Bundle content is taken from the repo checkout when present; otherwise the
    digest-pinned bundle image is pulled with crane.
    """
    index = load_index(args.index, args.cache, force=args.refresh)
    if args.exclude_index:
        skipped = set()
        for ex in args.exclude_index.split(","):
            ex = ex.strip()
            skipped |= set(load_index(ex, args.cache))
        log(f"excluding {len(skipped)} package(s) present in {args.exclude_index}")
        index = {p: i for p, i in index.items() if p not in skipped}
    items = select_bundles(index, skip_prerelease=args.skip_prerelease, all_bundles=args.all)
    if args.package:
        items = [i for i in items if i[0] == args.package]
    return items


def containers_of(pod):
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for c in pod.get(key) or []:
            if isinstance(c, dict):
                yield c


def pod_psa_requirement(pod):
    """Return (required_level, findings) for one pod spec."""
    level = "restricted"
    findings = []

    def bump(new_level, why):
        nonlocal level
        findings.append((new_level, why))
        if PSA_ORDER[new_level] > PSA_ORDER[level]:
            level = new_level

    for fld in ("hostNetwork", "hostPID", "hostIPC"):
        if pod.get(fld) is True:
            bump("privileged", f"pod sets {fld}=true")

    for v in pod.get("volumes") or []:
        if isinstance(v, dict) and "hostPath" in v:
            bump("privileged", "hostPath volume")

    pod_sc = pod.get("securityContext") or {}
    pod_seccomp = (pod_sc.get("seccompProfile") or {}).get("type")
    pod_run_as_non_root = pod_sc.get("runAsNonRoot")
    pod_run_as_user = pod_sc.get("runAsUser")

    for c in containers_of(pod):
        name = c.get("name", "<unnamed>")
        sc = c.get("securityContext") or {}

        if sc.get("privileged") is True:
            bump("privileged", f"container {name}: privileged=true")
        if sc.get("procMount") == "Unmasked":
            bump("privileged", f"container {name}: procMount=Unmasked")

        for port in c.get("ports") or []:
            if isinstance(port, dict) and port.get("hostPort"):
                bump("privileged", f"container {name}: hostPort={port['hostPort']}")

        caps = sc.get("capabilities") or {}
        added = [str(x).upper() for x in (caps.get("add") or [])]
        dropped = [str(x).upper() for x in (caps.get("drop") or [])]
        for cap in added:
            if cap == "ALL" or cap not in BASELINE_CAPS:
                bump("privileged", f"container {name}: adds capability {cap}")
        for cap in added:
            if cap != "NET_BIND_SERVICE":
                bump("baseline", f"container {name}: restricted forbids adding {cap}")
        if "ALL" not in dropped:
            bump("baseline", f"container {name}: does not drop ALL capabilities")

        ape = sc.get("allowPrivilegeEscalation")
        if ape is not False:
            bump("baseline", f"container {name}: allowPrivilegeEscalation is not false")

        rnr = sc.get("runAsNonRoot", pod_run_as_non_root)
        run_as = sc.get("runAsUser", pod_run_as_user)
        if isinstance(run_as, int) and run_as == 0:
            bump("baseline", f"container {name}: runAsUser=0")
        elif rnr is not True:
            bump("baseline", f"container {name}: runAsNonRoot is not true")

        seccomp = (sc.get("seccompProfile") or {}).get("type") or pod_seccomp
        if seccomp not in ("RuntimeDefault", "Localhost"):
            bump("baseline", f"container {name}: seccompProfile is not RuntimeDefault/Localhost")

    return level, findings


def walk_pod_specs(node, path="$"):
    """Yield (path, pod_dict) for every pod-spec-like dict in node."""
    if isinstance(node, dict):
        conts = node.get("containers")
        if isinstance(conts, list) and any(isinstance(c, dict) for c in conts):
            yield path, node
            return
        for key, value in node.items():
            yield from walk_pod_specs(value, f"{path}.{key}")
    elif isinstance(node, list):
        for i, item in enumerate(node):
            yield from walk_pod_specs(item, f"{path}[{i}]")


def parse_namespace_template(raw):
    """Parse operatorframework.io/suggested-namespace-template.

    Returns dict with keys: name, labels (pod-security.kubernetes.io/* only),
    error. Never raises.
    """
    result = {"name": None, "labels": {}, "error": None}
    if not raw:
        result["error"] = None
        return result
    doc = None
    try:
        doc = json.loads(raw)
    except Exception:
        try:
            proc = subprocess.run(["yq", "-o=json", "eval", "-"], input=raw,
                                  capture_output=True, text=True, timeout=30)
            if proc.returncode == 0 and proc.stdout.strip():
                doc = json.loads(proc.stdout)
        except Exception:
            doc = None
    if isinstance(doc, list):
        doc = doc[0] if doc else None
    if not isinstance(doc, dict):
        result["error"] = "suggested-namespace-template is not a JSON/YAML object"
        return result
    md = doc.get("metadata") or {}
    result["name"] = md.get("name")
    psa = {str(k): str(v) for k, v in (md.get("labels") or {}).items()
           if str(k).startswith("pod-security.kubernetes.io/")}
    result["labels"] = psa
    bad = [v for k, v in psa.items() if k in ("pod-security.kubernetes.io/enforce",
                                              "pod-security.kubernetes.io/warn",
                                              "pod-security.kubernetes.io/audit")
           and PSA_ORDER.get(str(v).lower()) is None]
    if bad:
        result["error"] = f"unknown PSA level(s) in template labels: {', '.join(bad)}"
    return result


def scc_use_grants(csv_doc):
    """Collect SCC 'use' (and manage) grants from RBAC in the CSV."""
    grants = []   # dicts: scope, names(list, [] means all), manage(bool)
    install = (csv_doc.get("spec") or {}).get("install") or {}
    for scope, key in (("namespace", "permissions"), ("cluster", "clusterPermissions")):
        for perm in (install.get("spec") or {}).get(key) or []:
            for rule in perm.get("rules") or []:
                resources = [str(r).lower() for r in (rule.get("resources") or [])]
                if "securitycontextconstraints" not in resources and "securitycontextconstraintses" not in resources:
                    # exact plural is 'securitycontextconstraints'; tolerate plural variant above
                    if not any(r.replace(" ", "") == "securitycontextconstraints" for r in resources):
                        continue
                verbs = [str(v).lower() for v in (rule.get("verbs") or [])]
                wildcard = "*" in verbs
                names = [str(n) for n in (rule.get("resourceNames") or [])]
                if wildcard or "use" in verbs:
                    grants.append({"scope": scope, "verb": "use", "names": names})
                manage = sorted({v for v in verbs if v in ("create", "update", "patch", "delete", "bind", "escalate")})
                if wildcard or manage:
                    grants.append({"scope": scope, "verb": "manage",
                                   "names": names, "verbs": manage or ["*"]})
    return grants


def classify_scc(name):
    return SCC_LEVEL.get(name.lower(), None)


def analyze_csv(csv_doc):
    """Return a findings dict for one parsed CSV."""
    result = {
        "deploy_required": "restricted",
        "deploy_findings": [],
        "operand_required": "restricted",
        "operand_findings": [],
        "operand_pod_count": 0,
        "scc_use": [],
        "scc_manage": [],
        "suggested_namespace": None,
        "install_modes": [],
        "psa_template": {"name": None, "labels": {}, "error": None, "present": False},
        "psa_csv_metadata_labels": {},
        "error": None,
    }

    meta = csv_doc.get("metadata") or {}
    annotations = meta.get("annotations") or {}
    result["suggested_namespace"] = annotations.get("operatorframework.io/suggested-namespace")
    result["psa_csv_metadata_labels"] = {str(k): str(v) for k, v in (meta.get("labels") or {}).items()
                                         if str(k).startswith("pod-security.kubernetes.io/")}
    raw_tmpl = annotations.get("operatorframework.io/suggested-namespace-template")
    if raw_tmpl:
        parsed = parse_namespace_template(raw_tmpl)
        parsed["present"] = True
        result["psa_template"] = parsed
    else:
        result["psa_template"] = {"name": None, "labels": {}, "error": None, "present": False}

    spec = csv_doc.get("spec") or {}
    install_spec = (spec.get("install") or {}).get("spec") or {}
    for mode in spec.get("installModes") or []:
        if isinstance(mode, dict) and mode.get("supported"):
            result["install_modes"].append(str(mode.get("type")))

    for dep in install_spec.get("deployments") or []:
        pod = ((dep.get("spec") or {}).get("template") or {}).get("spec") or {}
        lvl, finds = pod_psa_requirement(pod)
        result["deploy_findings"].extend(f"{dep.get('name', '?')}: {f}" for f in finds)
        if PSA_ORDER[lvl] > PSA_ORDER[result["deploy_required"]]:
            result["deploy_required"] = lvl

    # Operand pods embedded in alm-examples (informational; OLMv0 never labels those namespaces).
    alm = annotations.get("alm-examples")
    if alm:
        try:
            examples = json.loads(alm)
        except Exception:
            examples = None
        if examples is not None:
            for path, pod in walk_pod_specs(examples):
                lvl, finds = pod_psa_requirement(pod)
                result["operand_pod_count"] += 1
                result["operand_findings"].extend(f"{path}: {f}" for f in finds)
                if PSA_ORDER[lvl] > PSA_ORDER[result["operand_required"]]:
                    result["operand_required"] = lvl

    for grant in scc_use_grants(csv_doc):
        if grant["verb"] == "use":
            result["scc_use"].append(grant)
        else:
            result["scc_manage"].append(grant)

    return result


def action_for(fa, verdict):
    """Map (findings, verdict) to the OLMv1 guidance action."""
    tmpl = fa.get("psa_template") or {}
    labels = tmpl.get("labels") or {}
    enforce = (labels.get("pod-security.kubernetes.io/enforce") or "").lower()
    required = fa["deploy_required"]
    if verdict == "reliant":
        if enforce and PSA_ORDER.get(enforce, -1) >= PSA_ORDER[required]:
            return "verify"
        if labels:
            return "fix-declaration"
        return "declare-psa"
    if verdict == "manual-review":
        return "review"
    return "none"


def verdict_for(fa):
    """Map findings to (verdict, reason)."""
    if fa["error"]:
        return "manual-review", f"bundle could not be analyzed: {fa['error']}"

    tmpl = fa.get("psa_template") or {}
    if tmpl.get("present") and tmpl.get("error"):
        return "manual-review", f"suggested-namespace-template cannot be used: {tmpl['error']}"

    use = fa["scc_use"]
    unknown = sorted({n for g in use for n in g["names"] if n and classify_scc(n) is None})
    use_all = any(not g["names"] for g in use)
    known_levels = [classify_scc(n) for g in use for n in g["names"]]
    if use_all:
        known_levels.append("privileged")
    known_levels = [k for k in known_levels if k]
    known_max = max(known_levels, key=lambda k: PSA_ORDER[k]) if known_levels else None

    required = fa["deploy_required"]

    if unknown:
        return "manual-review", f"unknown/custom SCCs in 'use' grants: {', '.join(unknown)}"

    if PSA_ORDER[required] > PSA_ORDER["restricted"]:
        if not use:
            return "manual-review", (
                f"installed pods need {required} enforce level but the bundle grants no SCC "
                f"'use' rights; admission today is unexplained (payload-static labels or broken)"
            )
        if PSA_ORDER[known_max] >= PSA_ORDER[required]:
            ns = fa.get("suggested_namespace") or ""
            scope = "openshift-* namespace (OLMv0 CSV labeler is load-bearing)" if ns.startswith("openshift-") else (
                "non-openshift namespace (generic sync controller, not OLMv0 specific)"
                if ns else "namespace unknown (OLMv0 labeler covers openshift-* installs)")
            return "reliant", f"pods need {required}; granted SCCs map to {known_max}; install target: {scope}"
        return "manual-review", (
            f"pods need {required} but granted SCCs map only to {known_max}; "
            f"cannot be admitted via SCC-derived namespace labels"
        )

    if PSA_ORDER[(known_max or "restricted")] > PSA_ORDER["restricted"]:
        return "elevated-unnecessary", "elevated SCC 'use' grants but installed pods are restricted-clean"

    return "clean", "no findings above restricted"


def audit_bundle(pkg, version, csvs, is_pre):
    """Audit one chosen bundle. Returns (row, verdict, action)."""
    fa = {"deploy_required": "restricted", "deploy_findings": [], "operand_required": "restricted",
          "operand_findings": [], "operand_pod_count": 0, "scc_use": [], "scc_manage": [],
          "suggested_namespace": None, "install_modes": [],
          "psa_template": {"name": None, "labels": {}, "error": None, "present": False},
          "psa_csv_metadata_labels": {}, "error": None}
    try:
        merged = analyze_csv(load_yaml_docs(csvs[0])[0])
        if PSA_ORDER[merged["deploy_required"]] > PSA_ORDER[fa["deploy_required"]]:
            fa["deploy_required"] = merged["deploy_required"]
        fa["deploy_findings"] = merged["deploy_findings"]
        fa["operand_required"] = merged["operand_required"]
        fa["operand_findings"] = merged["operand_findings"]
        fa["operand_pod_count"] = merged["operand_pod_count"]
        fa["scc_use"] = merged["scc_use"]
        fa["scc_manage"] = merged["scc_manage"]
        fa["suggested_namespace"] = merged["suggested_namespace"]
        fa["install_modes"] = merged["install_modes"]
        fa["psa_template"] = merged["psa_template"]
        fa["psa_csv_metadata_labels"] = merged["psa_csv_metadata_labels"]
    except Exception as exc:  # noqa: BLE001 - keep auditing, flag for review
        fa["error"] = f"{os.path.basename(csvs[0])}: {exc}"
    verdict, reason = verdict_for(fa)
    action = action_for(fa, verdict)
    scc_use_str = ",".join(
        (g["scope"] + ":" + (",".join(g["names"]) if g["names"] else "<all>")) for g in fa["scc_use"])
    known = [classify_scc(n) for g in fa["scc_use"] for n in g["names"]] or (
        ["privileged"] if any(not g["names"] for g in fa["scc_use"]) else [])
    known = [k for k in known if k]
    known_max = max(known, key=lambda k: PSA_ORDER[k]) if known else ""
    scc_manage_str = ",".join(
        f"{g['scope']}:{'/'.join(g.get('verbs', ['?']))}:{','.join(g['names']) or '<all>'}"
        for g in fa["scc_manage"])
    tmpl = fa.get("psa_template") or {}
    tmpl_labels = tmpl.get("labels") or {}
    csv_meta_labels = fa.get("psa_csv_metadata_labels") or {}
    row = [
        pkg, version, "1" if is_pre else "0", fa["suggested_namespace"] or "",
        tmpl.get("name") or "",
        (tmpl_labels.get("pod-security.kubernetes.io/enforce") or ""),
        ",".join(f"{k.split('/', 1)[1]}={v}" for k, v in sorted(tmpl_labels.items())),
        ",".join(f"{k.split('/', 1)[1]}={v}" for k, v in sorted(csv_meta_labels.items())),
        ",".join(fa["install_modes"]), fa["deploy_required"], fa["operand_required"],
        str(fa["operand_pod_count"]), scc_use_str, known_max, scc_manage_str,
        "; ".join(fa["deploy_findings"]), "; ".join(fa["operand_findings"]),
        verdict, action, reason,
    ]
    return row, verdict, action


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", default="operators", help="operator bundle root (default: operators)")
    ap.add_argument("--out", default=None,
                    help="output TSV file, or - for stdout (default: psa-olm0-audit.tsv, or psa-olm0-audit-<tag>.tsv with --index)")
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
                    help="prefer the newest non-prerelease bundle per package; release candidates are ignored unless no release exists")
    args = ap.parse_args()

    if shutil.which("yq") is None:
        log("error: 'yq' not found on PATH (https://mikefarah.gitbook.io/yq).")
        return 2
    if args.root and not os.path.isdir(args.root):
        log(f"note: bundle root '{args.root}' not found; bundles will be pulled from the index")
        args.root = None
    if args.cache is None:
        args.cache = os.path.join(os.path.abspath(args.root or os.getcwd()), ".fbc-cache")

    try:
        items = select_index_bundles(args)
    except Exception as exc:  # noqa: BLE001 - index pull/parse failures are fatal for the run
        log(f"error: cannot read index {args.index}: {exc}")
        return 2
    if args.package and not items:
        log(f"error: package '{args.package}' not found in index {args.index}")
        return 2

    if args.out is None:
        tag = args.index.rsplit(":", 1)[-1] if ":" in args.index else "index"
        args.out = f"psa-olm0-audit-{tag}.tsv"

    header = ["package", "version", "prerelease", "suggested_namespace",
              "psa_template_ns", "psa_template_enforce", "psa_template_labels",
              "psa_csv_metadata_labels", "install_modes",
              "required_level", "operand_required", "operand_pods", "scc_use",
              "scc_use_known_max", "scc_manage", "deploy_findings", "operand_findings",
              "verdict", "action", "reason"]
    rows = []
    counts = Counter()
    action_counts = Counter()
    for i, (pkg, version, bundle_name, bundle_image) in enumerate(items, 1):
        try:
            bundle_dir = ensure_bundle_dir(args.root, args.cache, pkg, version, bundle_image)
        except Exception as exc:  # noqa: BLE001
            rows.append([pkg] + [""] * (len(header) - 4) +
                         ["manual-review", "review", f"cannot fetch bundle {bundle_image}: {exc}"])
            counts["manual-review"] += 1
            action_counts["review"] += 1
            continue
        csvs = find_csvs(bundle_dir)
        if not csvs:
            rows.append([pkg] + [""] * (len(header) - 4) +
                         ["manual-review", "review",
                          f"no *.clusterserviceversion.yaml in bundle {bundle_name} ({bundle_image})"])
            counts["manual-review"] += 1
            action_counts["review"] += 1
            continue
        _, is_pre = parse_version(version)
        row, verdict, action = audit_bundle(pkg, version, csvs, is_pre)
        rows.append(row)
        counts[verdict] += 1
        action_counts[action] += 1
        if i % 10 == 0:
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
