#!/usr/bin/env bash
# Boot an Amazon Linux 2023 kernel in a VM with the analyzer image as root filesystem, and check that
# bpf.c compiles, that the probes attach, and that IMDSv1/v2 calls are classified.
#
# usage: run-vm.sh IMAGE KERNEL_PACKAGE     e.g. run-vm.sh imds:ci kernel6.12
# Needs docker and qemu-system. Uses KVM when available, otherwise emulation (a few minutes).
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

docker export "$CID" -o "$WORK/rootfs.tar"
# shellcheck disable=SC2086
docker run --rm ${DOCKER_RUN_ARGS:-} -e KERNEL="$KERNEL" -e RPM_ARCH="$RPM_ARCH" -v "$WORK:/work" \
    -v "$HERE/guest_check.py:/guest_check.py:ro" "$AL2023" bash -euo pipefail -c '
    dnf -q install -y cpio findutils tar "dnf-command(download)" >/dev/null
    dnf -q download --releasever=latest --forcearch="$RPM_ARCH" --destdir=/rpms "$KERNEL" "$KERNEL-devel"
    rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-amazon-linux-2023
    rpm -K /rpms/*.rpm
    mkdir /root-fs /kernel
    tar -xf /work/rootfs.tar -C /root-fs
    cd /kernel
    for rpm in /rpms/*.rpm; do rpm2cpio "$rpm" | cpio -idm --quiet; done
    release="$(ls lib/modules)"
    cp "lib/modules/$release/vmlinuz" /work/vmlinuz
    mkdir -p "/root-fs/usr/lib/modules/$release" /root-fs/usr/src/kernels
    cp -a "usr/src/kernels/$release" /root-fs/usr/src/kernels/
    ln -sfn "/usr/src/kernels/$release" "/root-fs/usr/lib/modules/$release/build"
    cp /guest_check.py /root-fs/guest_check.py
    printf "%s\n" "#!/bin/sh" "cd /opt/imds-analyzer" \
        "exec python3 /guest_check.py --header \"Authorization: Bearer synthetic-secret\"" > /root-fs/init
    chmod +x /root-fs/init
    rm -f /root-fs/dev/console
    mknod /root-fs/dev/console c 5 1 # init has no output without it
    cd /root-fs && find . | cpio -o -H newc --quiet > /work/initrd
    rm /work/rootfs.tar
    chmod a+r /work/vmlinuz /work/initrd'

if [ -w /dev/kvm ] && [ "$RPM_ARCH" = "$(uname -m)" ]; then
    QEMU+=(-accel kvm -cpu host)
else
    QEMU+=(-accel tcg -cpu max)
fi

timeout "${VM_TIMEOUT:-1200}" "${QEMU[@]}" -m 5G -smp 2 -nographic -no-reboot -nic none \
    -kernel "$WORK/vmlinuz" -initrd "$WORK/initrd" \
    -append "console=$CONSOLE panic=-1 quiet rdinit=/init" </dev/null | tee "$WORK/console.log"

grep -q "INTEGRATION PASS" "$WORK/console.log"
