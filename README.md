aws-imds-packet-analyzer
=========================

A tiny toolset to build and deploy the aws-imds-packet-analyzer as a privileged DaemonSet.

Files
- `daemonset.yaml` - Kubernetes DaemonSet (hostNetwork + privileged container), with the image pinned by digest.
- `k8s/` - Demo pods that make one IMDSv1 or IMDSv2 request, to check that the analyzer works, see below.
- `Dockerfile` - Builds the image from Ubuntu's `python3-bpfcc` package and the files below.
- `bpf.c` - eBPF program, copied from [aws/aws-imds-packet-analyzer](https://github.com/aws/aws-imds-packet-analyzer) at commit `18f15c9393f00515443702a912ed6dd9605c09e1`, with local changes to the payload read (marked in the file).
- `imds_snoop.py` - User-space tracer, from the same upstream commit with local changes.
- `imds_ai_triage.py`, `ai-triage.yaml` - Optional analysis of the findings by an LLM, see below.
- `tests/` - Unit tests, run with `python3 -m unittest discover -s tests`, and a test in a VM, see below.
- `build.sh` - Small helper to build the image locally.

Build & push

1. Edit the image name in `daemonset.yaml` (replace `ghcr.io/azman0101` with your registry URL).
2. Build and tag the image locally:

```bash
./build.sh ghcr.io/azman0101/aws-imds-packet-analyzer:latest
```

3. Push to your registry:

```bash
docker push ghcr.io/azman0101/aws-imds-packet-analyzer:latest
```

Deploy to Kubernetes

```bash
kubectl create namespace default # if it does not exist
kubectl apply -f daemonset.yaml
kubectl rollout status -n default daemonset/aws-imds-packet-analyzer
```

If your image is private, create the pull secret that `daemonset.yaml` refers to, with a GitHub token that only has the `read:packages` scope. The token is read from the keyboard and stdin, so that it is neither in the shell history nor in a file:

```bash
GHCR_USER=your-github-username
printf 'Token: '; read -rs GHCR_TOKEN; echo
printf '{"auths":{"ghcr.io":{"username":"%s","password":"%s"}}}' "$GHCR_USER" "$GHCR_TOKEN" |
  kubectl create secret generic ghcr-pull-secret -n default \
    --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=/dev/stdin
unset GHCR_TOKEN
```

Try it

On EC2 nodes, once the DaemonSet runs:

```bash
kubectl apply -f k8s/
kubectl logs -n default imdsv1-demo-pod # the instance ID, or HTTP 401 if the instance requires IMDSv2
kubectl logs -n default imdsv2-demo-pod
kubectl logs -n default -l app=aws-imds-packet-analyzer --since=5m --tail=-1 | grep curl
kubectl delete -f k8s/
```

The IMDSv1 request appears as `[WARNING] IMDSv1(!) (pid:...:curl) ...`, even if it was refused. The IMDSv2 one appears as `[INFO] IMDSv2 ...`, thanks to `IMDS_LOG_V2_USAGE=true`.

Update the image

Each push to `main` publishes a new image, but `daemonset.yaml` and `ai-triage.yaml` keep the one they name until its digest is changed in both:

```bash
IMAGE=ghcr.io/azman0101/azman0101/aws-imds-packet-analyzer-k8s
docker buildx imagetools inspect "$IMAGE:<commit SHA on main>" --format '{{.Manifest.Digest}}'
gh attestation verify "oci://$IMAGE@<digest>" --repo azman0101/aws-imds-packet-analyzer-k8s
```

Use this command to find the digest: the last one in the logs of the build is that of the signature, not of the image.

Notes and caveats
- The container requires privileged access and host mounts (`/proc`, `/sys`, `/lib/modules`, `/usr/src`) to inspect packets and kernel data.
- BCC compiles `bpf.c` on the node at startup, so it needs headers matching the running kernel: either the node's kernel-devel package (`/lib/modules`, `/usr/src`) or a kernel built with `CONFIG_IKHEADERS`.
- Running this DaemonSet in production requires security review because it runs privileged and accesses host internals.
- Only process IDs and names are logged. Set `IMDS_LOG_ARGV=true` to also log command lines: they often contain credentials, and only the IMDS token is redacted. The request itself, headers included, is always logged.
- `IMDS_LOG_LEVEL=DEBUG` also logs the IMDSv2 calls.

Supported kernels

| Kernel | x86_64 | arm64 (Graviton) |
|---|---|---|
| Amazon Linux 2023: 6.1, 6.12, 6.18 | VM test | VM test |
| Bottlerocket: 6.1, 6.12, 6.18 | VM test | VM test |
| Ubuntu 6.8, 6.11, 6.14, 6.17 | compile | not verified |
| Ubuntu 7.0 | **does not compile** | not verified |

Known limit: on kernel 6.1, a request sent with `sendfile` is not detected. On 6.12 and 6.18 it is reported as `{MISSING PAYLOAD}`, because its content cannot be read. This should be rare for IMDS calls, which HTTP clients send from memory.

"VM test" boots the kernel with the image as root filesystem and checks that `bpf.c` compiles, that probes attach, and that IMDSv1/v2 calls to a fake IMDS are classified. "Compile" only compiles `bpf.c` against the kernel headers and loads it through the verifier of another kernel. To run the VM test (needs docker and QEMU):

```bash
docker build -t imds:local .
tests/integration/run-vm.sh imds:local kernel6.12
```

EKS rollout constraints
- Only deploy on the kernels verified above. On a kernel whose headers BCC 0.35 does not support, such as 7.0, the pods crash-loop.
- Check the nodes before a rollout, `kubectl get nodes -L kubernetes.io/arch -o custom-columns=NAME:.metadata.name,KERNEL:.status.nodeInfo.kernelVersion,ARCH:.status.nodeInfo.architecture`, and again before each AMI upgrade: a new AMI can change the kernel.
- In a cluster with mixed kernels, label the supported nodes and add a matching `nodeSelector` to `daemonset.yaml`.
- The headers of the running kernel must be available on the node, see above.
- The pods have the `system-node-critical` priority: on a full node, pods with a lower priority can be evicted to make room for them. If a `ResourceQuota` restricts this priority class in your cluster, it must allow it in the namespace of the DaemonSet.
- Fargate nodes are excluded: they run neither DaemonSets nor privileged pods, so the IMDS calls of Fargate pods are not monitored.
- Start with one node group. The image is pinned by digest, so nodes added later run the same version.

Bottlerocket
- No change to `daemonset.yaml` is needed for the headers: Bottlerocket 6.1 ships them, and on 6.12 and 6.18 BCC loads the signed `kheaders` module of the node from the `/lib/modules` mount. This is why the image has `kmod` and `xz-utils`, and why the pod must be allowed to load modules.
- Kernel lockdown must be `none` or `integrity` (the default). `confidentiality` blocks BPF from reading kernel memory.
- The VM test uses the kernels published in the Bottlerocket kernel kit, with lockdown in `integrity` mode. It does not run the whole OS: its SELinux policy lets privileged pods use BPF and load modules according to its source, but this has not been tested on a node.

Set the hop limit to 1

With a hop limit of 1, pods that have their own network cannot get an IMDSv2 token, and so cannot use the role of the node. Pods with `hostNetwork` are not affected. To find out what it would break:

1. Deploy the analyzer with `IMDS_LOG_V2_USAGE=true`, as in `daemonset.yaml`. IMDSv2 calls are otherwise only logged at `DEBUG` level, and the pods that use IMDSv2 today are the ones that break.
2. Leave it running, and restart the workloads: many of them only call IMDS when they start.
3. Run the triage below. It lists the workloads as `BREAKS`, `to check` or `none`, and tells which ones read the credentials of the node role.
4. Fix the workloads that break, set the hop limit to 1 on one node group first, then on the others. Require IMDSv2 too: the hop limit does not stop IMDSv1.

System components, according to their default configuration:

| Component | Network | With a hop limit of 1 |
|---|---|---|
| `aws-node` (VPC CNI), `efs-csi-node`, `aws-node-termination-handler` | `hostNetwork` | Not affected |
| `ebs-csi-node` | pod | Falls back to the Kubernetes API, and can then overestimate the volumes that some instance types can attach. AWS recommends `node.hostNetwork=true`. |
| AWS Load Balancer Controller | pod | Set `--aws-region` and `--aws-vpc-id` |
| Karpenter | pod | Set `AWS_REGION`: it does not start without a region |

`check-hop-limit.sh` lists the Ready EC2 nodes of a cluster with the hop limit of their instance, the wrong ones first. It needs `kubectl`, `jq` and the AWS CLI, only reads, and returns 1 if a node has a hop limit above 1 or accepts IMDSv1:

```
./check-hop-limit.sh ~/.kube/config
```

Only the IPv4 address of IMDS, `169.254.169.254`, is monitored: not `fd00:ec2::254`, which is disabled by default.

Context of the calls

Each call is logged with `Context: network=... token=... container=...`:
- `network`: `host` if the caller uses the network of the node, `pod` if it has its own.
- `token`: whether the process has asked for an IMDSv2 token. `none`, `requested` (but never used, so the request probably failed), `used`, or `unknown` if the process is older than the analyzer.
- `container`: the start of the container ID. `none` for a process of the node, and on nodes that still use cgroup v1.

This is what explains an IMDSv1 call:

| `token` | `network` | Cause |
|---|---|---|
| `none` | any | The client does not try IMDSv2: upgrade it, or stop using IMDS. |
| `requested` | `pod` | Probably a hop limit that is already 1. Upgrading the client does not help. |
| `requested` | `host` | Not the hop limit: look for a proxy or a firewall rule that blocks `PUT` requests. |
| `used` | any | One of the libraries of the process still uses IMDSv1. |

With `IMDS_LOG_V2_USAGE=true`, the IMDSv2 calls are logged at `INFO` level at most once per hour for each container and path, with the user agent but without the other headers.

AI triage (optional)
- `imds_ai_triage.py` groups the calls of the last day by workload, and applies the rules above. It also recognizes the libraries that look for another cloud, such as Azure, at the same address: there is nothing to migrate. It then asks an LLM, through LiteLLM, which component makes the calls, if it is legitimate, and what to change. `ai-triage.yaml` runs it daily, in its own pod without privileges: the DaemonSet never has the API key.
- Sent to the LLM: process names, the HTTP methods, the paths without their query strings, the user agent, the context above except the container ID, the namespace and name of the workload, its image, the diagnosis and the number of calls. Workloads control some of these values: read the analysis as advice, and nothing acts on it.
- The logs are read from the pods of the analyzer: run the triage before you deploy a new version, which replaces them.
- To name the workloads, the job can list the pods of the whole cluster. Remove the `ClusterRole` and its binding from `ai-triage.yaml` to do without. The containers deleted before the job runs are reported as unknown.
- Models are in order of preference. Failures are retried for 30 minutes (`LITELLM_MAX_WAIT_SECONDS`), 5 to 60 seconds apart. The second model is only used after 12 minutes (`LITELLM_FALLBACK_AFTER_SECONDS`), as the Spot instance of the first one takes about 8 minutes to come back, or at once if LiteLLM refuses the first model. A wrong key fails at once. The table of calls is printed in all cases.

```bash
export LITELLM_MODEL=performant-model,basic-model
export LITELLM_API_KEY=... # e.g. from the macOS keychain
export LITELLM_BASE_URL=https://litellm.example.com

# Try it from your computer
kubectl logs -n default -l app=aws-imds-packet-analyzer --since=24h --tail=-1 |
  python3 imds_ai_triage.py - --pods <(kubectl get pods -A -o json)

# Deploy it. The key is read from stdin, so that it does not appear in the process list.
printf '%s\n' "LITELLM_MODEL=$LITELLM_MODEL" "LITELLM_API_KEY=$LITELLM_API_KEY" "LITELLM_BASE_URL=$LITELLM_BASE_URL" |
  kubectl create secret generic imds-ai-litellm -n default --from-env-file=/dev/stdin
kubectl apply -f ai-triage.yaml
kubectl create job -n default --from=cronjob/imds-ai-triage imds-ai-triage-now
kubectl logs -n default -f job/imds-ai-triage-now
```

Supply chain
- The base image, and the images of `daemonset.yaml`, `ai-triage.yaml` and `k8s/`, are pinned by digest and the GitHub Actions by commit SHA. Dependabot proposes the updates, except for the analyzer image itself, see "Update the image".
- Pull requests only build the image. Only pushes to `main` publish it, with an SBOM and a signed provenance attestation:

```bash
gh attestation verify oci://ghcr.io/azman0101/azman0101/aws-imds-packet-analyzer-k8s:test --repo azman0101/aws-imds-packet-analyzer-k8s
```

- To update `bpf.c`, copy it from a reviewed upstream commit, re-apply the local changes, and change the commit above.
