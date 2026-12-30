aws-imds-packet-analyzer
=========================

A tiny toolset to build and deploy the aws-imds-packet-analyzer as a privileged DaemonSet.

Files
- `daemonset.yaml` - Kubernetes DaemonSet + Namespace manifest (hostNetwork + privileged container).
- `Dockerfile` - Builds the image from Ubuntu's `python3-bpfcc` package and the files below.
- `bpf.c` - eBPF program, copied from [aws/aws-imds-packet-analyzer](https://github.com/aws/aws-imds-packet-analyzer) at commit `18f15c9393f00515443702a912ed6dd9605c09e1`, with one local change for kernel 6.17 (marked in the file).
- `imds_snoop.py` - User-space tracer, from the same upstream commit with local changes.
- `tests/` - Unit tests, run with `python3 -m unittest discover -s tests`.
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
- `bpf.c` compiles with this image against kernels 6.1 and 6.12 (Amazon Linux 2023), 6.8, 6.11, 6.14 and 6.17 (Ubuntu). It does **not** compile on 6.18 (Amazon Linux 2023) and 7.0 (Ubuntu): BCC 0.35 is too old for their headers.
- Running this DaemonSet in production requires security review because it runs privileged and accesses host internals.

Supply chain
- The base image is pinned by digest and the GitHub Actions by commit SHA; Dependabot proposes the updates.
- Pull requests only build the image. Only pushes to `main` publish it, with an SBOM and a signed provenance attestation:

```bash
gh attestation verify oci://ghcr.io/azman0101/azman0101/aws-imds-packet-analyzer-k8s:test --repo azman0101/aws-imds-packet-analyzer-k8s
```

- To update `bpf.c`, copy it from a reviewed upstream commit, re-apply the local change if upstream still lacks it, and change the commit above.
