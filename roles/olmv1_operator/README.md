# olmv1_operator

Install a certified operator with OLMv1 and check that it becomes ready.

## Requirements

* A disposable OpenShift 5.1 or newer cluster with OLMv1 available
  (TechPreviewNoUpgrade on 5.1).
* A ClusterCatalog that serves the certified-operators index image. The
  default catalog name is `openshift-certified-operators`.
.
* `kubernetes.core` collection.

## Role Variables

| Variable | Default | Description |
| --- | --- | --- |
| `olmv1_operator_mode` | `install` | `install` or `cleanup` |
| `olmv1_operator_timeout_retries` | `40` | polls for the `Installed` condition |
| `olmv1_operator_timeout_delay` | `15` | seconds between polls |
| `olmv1_operator_namespace` | `""` | optional namespace to install into; created by the role. When empty, the namespace is omitted and OLMv1 manages it (requires BoxcutterRuntime) |
| `olmv1_operator_evidence_dir` | `{{ playbook_dir }}/olmv1-evidence/{{ olmv1_run_date }}` | where to write evidence and `results.tsv` |
| `package` | (set by play) | package name from the catalog |
| `olmv1_run_date` | (set by play) | run date, used for the evidence directory |
| `openshift_cluster_version` | (set by play) | recorded in stats |

## What it does

Install mode creates a `ClusterExtension` with the package name and no
version (OLMv1 resolves the highest semver in the catalog). When
`olmv1_operator_namespace` is set, the role creates the namespace and installs
into it; this works on any cluster. When unset, the namespace is omitted and
OLMv1 creates a managed namespace owned by the extension, which requires the
BoxcutterRuntime feature gate (e.g. standard feature set does not have it).
The role then waits for the `Installed` condition, or for `Progressing` to report
`Retrying` or `Blocked`. On failure it writes `clusterextension.yaml` and
`clusterobjectsets.yaml` to the evidence directory, appends one line to
`results.tsv`, and pushes stats.

Cleanup mode deletes the `ClusterExtension`. OLMv1 uses Kubernetes cascading
deletion, so this removes the operator's resources and its managed namespace.
Only run this on a disposable cluster.
