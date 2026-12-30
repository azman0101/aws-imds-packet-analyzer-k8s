aws-imds-packet-analyzer
=========================

A tiny toolset to build and deploy the aws-imds-packet-analyzer as a privileged DaemonSet.

Files
- `daemonset.yaml` - Kubernetes DaemonSet + Namespace manifest (hostNetwork + privileged container).
- `Dockerfile` - Builds the image from Ubuntu's `python3-bpfcc` package and the files below.
- `bpf.c` - eBPF program, copied from [aws/aws-imds-packet-analyzer](https://github.com/aws/aws-imds-packet-analyzer) at commit `18f15c9393f00515443702a912ed6dd9605c09e1`, with local changes to the payload read (marked in the file).
- `imds_snoop.py` - User-space tracer, from the same upstream commit with local changes.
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
kubectl apply -f daemonset.yaml
```

Notes and caveats
- The container requires privileged access and host mounts (`/proc`, `/sys`, `/lib/modules`, `/usr/src`) to inspect packets and kernel data.
- BCC compiles `bpf.c` on the node at startup, so it needs headers matching the running kernel: either the node's kernel-devel package (`/lib/modules`, `/usr/src`) or a kernel built with `CONFIG_IKHEADERS`.
- Running this DaemonSet in production requires security review because it runs privileged and accesses host internals.
- Only process IDs and names are logged. Set `IMDS_LOG_ARGV=true` to also log command lines: they often contain credentials, and only the IMDS token is redacted. The request itself, headers included, is always logged.
- `IMDS_LOG_LEVEL=DEBUG` also logs the IMDSv2 calls.

Supported kernels

| Kernel | x86_64 | arm64 (Graviton) |
|---|---|---|
| Amazon Linux 2023, 6.1 | VM test | not verified yet |
| Amazon Linux 2023, 6.12 | VM test | not verified yet |
| Amazon Linux 2023, 6.18 | **does not compile** | not verified |
| Ubuntu 6.8, 6.11, 6.14, 6.17 | compile | not verified |
| Ubuntu 7.0 | **does not compile** | not verified |

"VM test" boots the kernel with the image as root filesystem and checks that `bpf.c` compiles, that probes attach, and that IMDSv1/v2 calls to a fake IMDS are classified. "Compile" only compiles `bpf.c` against the kernel headers and loads it through the verifier of another kernel. To run the VM test (needs docker and QEMU):

```bash
docker build -t imds:local .
tests/integration/run-vm.sh imds:local kernel6.12
```

EKS rollout constraints
- **Do not deploy on Amazon Linux 2023 nodes running kernel 6.18.** `bpf.c` does not compile there with BCC 0.35 and the pods crash-loop. BCC 0.37 does not help as is: `bpf.c` does not compile with it either.
- Check the nodes before a rollout, `kubectl get nodes -L kubernetes.io/arch -o custom-columns=NAME:.metadata.name,KERNEL:.status.nodeInfo.kernelVersion,ARCH:.status.nodeInfo.architecture`, and again before each AMI upgrade: a new AMI can change the kernel.
- In a cluster with mixed kernels, label the supported nodes and add a matching `nodeSelector` to `daemonset.yaml`.
- The headers of the running kernel must be available on the node, see above.
- The DaemonSet uses the mutable tag `test`. For a controlled rollout, use the image digest instead and start with one node group.

Supply chain
- The base image is pinned by digest and the GitHub Actions by commit SHA; Dependabot proposes the updates.
- Pull requests only build the image. Only pushes to `main` publish it, with an SBOM and a signed provenance attestation:

```bash
gh attestation verify oci://ghcr.io/azman0101/azman0101/aws-imds-packet-analyzer-k8s:test --repo azman0101/aws-imds-packet-analyzer-k8s
```

- To update `bpf.c`, copy it from a reviewed upstream commit, re-apply the local changes, and change the commit above.
