# opcap-ansible
Contains Ansible playbooks for installing operators and checking status of the install.

## Usage

### OLMv1 install assessments

`olmv1-install.yml` answers one question: do the certified operators in a
release catalog install with OLMv1? For each package it creates a
`ClusterExtension`, waits for the `Installed` condition, records the result,
and deletes the extension again. It is the install leg of Track 1 of the
OLMv1 adoption plan. Update, uninstall, console and migration testing are
out of scope for this playbook.

Prerequisites:

* A disposable OpenShift 5.1 or newer cluster with OLMv1 available.
* A `ClusterCatalog` that serves the pinned certified-operators index image.
  The default name is `openshift-certified-operators`. Alternatively, set
  `olmv1_catalog_create=true` and the playbook creates the catalog pinned to
  `olmv1_catalog_image` for you.
* The `python3` and `crane` binaries on the control host (used to enumerate
  the package list from the FBC index image; bundles come from the published
  catalog on the cluster)
* The `kubernetes.core` collection

Pinning the build under test:

The catalog under test decides what gets installed; the tests source
exclusively from it (the `ClusterExtension` selects it by
`olm.operatorframework.io/metadata.name`), never from the other
ClusterCatalogs in the cluster. Pin the image with a digest for a
reproducible run:

* `olmv1_index_image` (enumeration) and `olmv1_catalog_image` (the catalog)
  both accept `repo/image@sha256:...`.
* When `olmv1_catalog_image` carries a digest, the playbook verifies that the
  `ClusterCatalog` actually serves that digest (via `resolvedSource`) and
  fails before any install if it does not.
* The catalog must report `Serving=True`; the playbook waits for it and fails
  with the catalog's conditions otherwise.
* `olmv1_catalog_create=true` creates the catalog pinned to
  `olmv1_catalog_image` when it does not exist yet (it never overwrites an
  existing catalog).

For a consistent run, enumerate and resolve from the same digest, e.g.:

```
ansible-playbook -e @vars.yml \
  -e olmv1_index_image=registry.redhat.io/redhat/certified-operator-index@sha256:<digest> \
  -e olmv1_catalog_image=registry.redhat.io/redhat/certified-operator-index@sha256:<digest> \
  -e olmv1_catalog_name=my-certified-pinned \
  -e olmv1_catalog_create=true \
  olmv1-install.yml
```

Namespace handling:

* By default the role omits `spec.namespace` and OLMv1 creates a managed
  namespace owned by the extension. This requires the BoxcutterRuntime
  feature gate.
* Set `olmv1_operator_namespace` to install into a namespace the role creates
  instead. This works on clusters without the gate.

Only run this on a disposable cluster. OLMv1 uses Kubernetes cascading
deletion: deleting the `ClusterExtension` removes the operator's resources
and its namespace.

Run the playbook:

```
ansible-navigator run olmv1-install.yml --container-engine podman --eei quay.io/opdev/opcap-ansible-ee:latest -e @vars.yml --penv K8S_AUTH_KUBECONFIG -m stdout
```

or with a virtual environment:

```
ansible-playbook -e @vars.yml -e olmv1_index_image=registry.redhat.io/redhat/certified-operator-index:v5.1 olmv1-install.yml
```

Results are appended to `olmv1-evidence/<date>/results.tsv`, and a line per
package is pushed via `set_stats` (key: `olmv1_operators`). For each package
that does not reach `Installed`, the role writes `clusterextension.yaml` and
`clusterobjectsets.yaml` to `olmv1-evidence/<date>/<package>/` before
cleanup.

### Setup
Set the following env vars:

```
export K8S_AUTH_VERIFY_SSL=no    # If you have a self-signed cert for your cluster
export K8S_AUTH_API_KEY=<snip>   # Easiest is to create a service account with cluster-admin, and pull the token from there
export K8S_AUTH_HOST=https://api.my-cluster.domain:6443
```
or if you prefer set:
```
export K8S_AUTH_KUBECONFIG=<path to your kubeconfig file>
```

Copy `var.yml.example` to `vars.yml` and modify accordingly. If `packages` value is empty, it will pull ALL packages from the catalog source.

### Run playbooks with Ansible Navigator

The fastest way to get started is to run the playbooks via `ansible-navigator` with an Ansible execution environment container image:

```
ansible-navigator run audits.yml --container-engine podman --eei quay.io/opdev/opcap-ansible-ee:latest -e @vars.yml --penv K8S_AUTH_VERIFY_SSL --penv K8S_AUTH_API_KEY --penv K8S_AUTH_HOST -m stdout
````

or if you prefer to provide a `kubeconfig`:

```
ansible-navigator run audits.yml --container-engine podman --eei quay.io/opdev/opcap-ansible-ee:latest -e @vars.yml --senv K8S_AUTH_KUBECONFIG=/dir/kubeconfig --eev /dir:/dir -m stdout
```

## Development

### Create a Python Virtual Environment

To avoid global installation of Python packages, we recommend a Python virtual environment to install all required dependencies and to run all Ansible-related tools:

```
python -m venv opcap-ansible
source opcap-ansible/bin/activate
pip install -r requirements.txt
```

To leave your virtual environment:

```
deactivate
```

### Run playbooks with Ansible Playbook


You can quickly run playbooks within your Python virtual environment:

```
ansible-playbook -e @vars.yml audits.yml
```

or

```
ansible-navigator run audits.yml --ee false -e @vars.yml
```


### Build a new execution environment image

If you add dependencies, you may want to build and test a new execution environment image:

```
ansible-builder build  --container-runtime=podman --tag=opcap-ansible-ee --prune-images --verbosity 3
```

### Misc

* Filenames should use the `.yml` suffix in favor of `.yaml`
