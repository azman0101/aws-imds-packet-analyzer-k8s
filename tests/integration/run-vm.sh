#!/usr/bin/env bash
# Boot the kernel of an EKS node OS in a VM with the analyzer image as root filesystem, and check that
# bpf.c compiles, that the probe attaches, and that IMDSv1/v2 calls are classified.
#
# usage: run-vm.sh IMAGE KERNEL
#   KERNEL: an Amazon Linux 2023 package (kernel, kernel6.12, kernel6.18)
#           or bottlerocket-6.1, bottlerocket-6.12, bottlerocket-6.18
# Needs docker, python3 and qemu-system. Uses KVM when available, otherwise emulation (a few minutes).
set -euo pipefail

IMAGE="$1"
KERNEL="$2"
HERE="$(cd "$(dirname "$0")" && pwd)"
AL2023="${AL2023_IMAGE:-public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:9e9af0f7601231ecd771b27e649d6a6e857f3b527d269950c648cc5eaf4cfa1f}"
WORK="$(mktemp -d)"
CID="$(docker create "$IMAGE")"
trap 'docker rm "$CID" >/dev/null; rm -rf "$WORK"' EXIT

ARCH="$(docker image inspect --format '{{.Architecture}}' "$IMAGE")"
case "$ARCH" in
    amd64) RPM_ARCH=x86_64;  QEMU=(qemu-system-x86_64);                       CONSOLE=ttyS0 ;;
    arm64) RPM_ARCH=aarch64; QEMU=(qemu-system-aarch64 -M virt,gic-version=3); CONSOLE=ttyAMA0 ;;
    *) echo "unsupported architecture: $ARCH" >&2; exit 2 ;;
esac

mkdir "$WORK/rpms"
CMDLINE="console=$CONSOLE panic=-1 quiet"
if [[ "$KERNEL" == bottlerocket-* ]]; then
    # Layers of public.ecr.aws/bottlerocket/bottlerocket-kernel-kit:v9.9.2, one per kernel.
    case "$KERNEL-$ARCH" in
        bottlerocket-6.1-amd64)  LAYER=c5ea9926246a7cd84e59feb66b495ce7a7be971bc6854ea8128fa6d676ab611f ;;
        bottlerocket-6.12-amd64) LAYER=6d0e77835d1668466a79e3f178ff364eb5b6f4a417d7c4d27aed47958d171703 ;;
        bottlerocket-6.18-amd64) LAYER=5679a371a2ce7a60a4d502bde82d40616ad13d281c454c0d9d2e5639a80e9ec6 ;;
        bottlerocket-6.1-arm64)  LAYER=ca3eb4413060a2962563b49e00756c0b97bd8583e8d402ac1e4361c37bc7ea18 ;;
        bottlerocket-6.12-arm64) LAYER=26bb73601e20db4676dd85240ea0f18e80c90fdc29e68abf92f1b9cac42f7b2a ;;
        bottlerocket-6.18-arm64) LAYER=ce0a07f432e9a80ec7c4839b37d6bbcd9d405c9da4446cc28eeaae5a875c159b ;;
        *) echo "unknown kernel: $KERNEL" >&2; exit 2 ;;
    esac
    REPO=bottlerocket/bottlerocket-kernel-kit
    TOKEN="$(curl -fsSL --retry 3 "https://public.ecr.aws/token/?scope=repository:$REPO:pull" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])')"
    curl -fsSL --retry 3 -H "Authorization: Bearer $TOKEN" -o "$WORK/layer.tar" \
        "https://public.ecr.aws/v2/$REPO/blobs/sha256:$LAYER"
    echo "$LAYER  $WORK/layer.tar" | sha256sum --check --quiet
    # Only what a node has: the headers of the 6.12+ development package are not on Bottlerocket nodes.
    tar -xf "$WORK/layer.tar" -C "$WORK/rpms" --strip-components=2 --wildcards \
        "Packages/*/$KERNEL-*" "Packages/*/bottlerocket-kernel-${KERNEL#bottlerocket-}-*" 2>/dev/null || true
    (cd "$WORK/rpms" && rm -f -- *-archive-* *-bootconfig-* *-fips-* *-headers-* *-metal-* *-mkfs-* *-neuron-* \
        *-sbom-* *-squashed-* *-module-integrity-*)
    [ "$KERNEL" = bottlerocket-6.1 ] || rm -f "$WORK"/rpms/*-devel-*
    ls "$WORK/rpms"
    CMDLINE+=" lockdown=integrity" # the default of most variants
    # These kernels ignore an external initrd: use a disk.
    CMDLINE+=" root=/dev/vda rootfstype=erofs ro init=/init"
    QEMU+=(-drive "file=$WORK/rootfs,format=raw,if=virtio")
else
    CMDLINE+=" rdinit=/init"
    QEMU+=(-initrd "$WORK/rootfs")
fi

docker export "$CID" -o "$WORK/rootfs.tar"
# shellcheck disable=SC2086
docker run --rm ${DOCKER_RUN_ARGS:-} -e KERNEL="$KERNEL" -e RPM_ARCH="$RPM_ARCH" -v "$WORK:/work" \
    -v "$HERE/guest_check.py:/guest_check.py:ro" "$AL2023" bash -euo pipefail -c '
    dnf -q install -y cpio erofs-utils findutils kmod tar "dnf-command(download)" >/dev/null
    if [[ "$KERNEL" != bottlerocket-* ]]; then
        dnf -q download --releasever=latest --forcearch="$RPM_ARCH" --destdir=/work/rpms "$KERNEL" "$KERNEL-devel"
        rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-amazon-linux-2023
        rpm -K /work/rpms/*.rpm
    fi
    mkdir /root-fs /kernel
    tar -xf /work/rootfs.tar -C /root-fs
    cd /kernel
    for rpm in /work/rpms/*.rpm; do rpm2cpio "$rpm" | cpio -idm --quiet; done
    mkdir -p /root-fs/usr/lib/modules /root-fs/usr/src/kernels
    if [[ "$KERNEL" == bottlerocket-* ]]; then
        cp boot/vmlinuz /work/vmlinuz
        cd /kernel/*/sys-root/usr
        release="$(ls share/bottlerocket/kernel-devel)"
        cp -a "lib/modules/$release" /root-fs/usr/lib/modules/
        cp -a "share/bottlerocket/kernel-devel/$release" /root-fs/usr/src/kernels/
        depmod -b /root-fs/usr "$release" || depmod -b /root-fs "$release"
    else
        release="$(ls lib/modules)"
        cp "lib/modules/$release/vmlinuz" /work/vmlinuz
        mkdir -p "/root-fs/usr/lib/modules/$release"
        cp -a "usr/src/kernels/$release" /root-fs/usr/src/kernels/
        ln -sfn "/usr/src/kernels/$release" "/root-fs/usr/lib/modules/$release/build"
    fi
    cp /guest_check.py /root-fs/guest_check.py
    printf "%s\n" "#!/bin/sh" "cd /opt/imds-analyzer" \
        "exec python3 /guest_check.py --header \"Authorization: Bearer synthetic-secret\"" > /root-fs/init
    chmod +x /root-fs/init
    rm -f /root-fs/dev/console
    mknod /root-fs/dev/console c 5 1 # init has no output without it
    if [[ "$KERNEL" == bottlerocket-* ]]; then
        mkfs.erofs --quiet /work/rootfs /root-fs
    else
        cd /root-fs && find . | cpio -o -H newc --quiet > /work/rootfs
    fi
    rm -rf /work/rootfs.tar /work/rpms/*
    chmod a+rw /work/vmlinuz /work/rootfs'

# QEMU does not recognize the self-extracting (zboot) arm64 images of Linux 6.1: unpack them.
python3 - "$WORK/vmlinuz" <<'PY'
import struct
import sys
import zlib

with open(sys.argv[1], "rb+") as f:
    data = f.read()
    if data[4:8] == b"zimg":
        offset, size = struct.unpack("<II", data[8:16])
        kernel = zlib.decompressobj(wbits=31).decompress(data[offset:offset + size])
        f.seek(0)
        f.truncate()
        f.write(kernel)
PY

if [ -w /dev/kvm ] && [ "$RPM_ARCH" = "$(uname -m)" ]; then
    QEMU+=(-accel kvm -cpu host)
else
    QEMU+=(-accel tcg -cpu max)
fi

timeout "${VM_TIMEOUT:-1200}" "${QEMU[@]}" -m 5G -smp 2 -nographic -no-reboot -nic none \
    -kernel "$WORK/vmlinuz" -append "$CMDLINE" </dev/null | tee "$WORK/console.log"

grep -q "INTEGRATION PASS" "$WORK/console.log"
