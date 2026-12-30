FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

# BCC comes from the signed Ubuntu archive only. kmod and xz-utils let BCC load
# and unpack the kernel's embedded headers (kheaders) when the node has no
# kernel-devel package installed.
# No `|| true` here: a missing package must fail the build.
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        kmod \
        python3-bpfcc \
        xz-utils && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /opt/imds-analyzer

# bpf.c is vendored from aws/aws-imds-packet-analyzer, see README.md.
COPY bpf.c imds_snoop.py imds_ai_triage.py LICENSE NOTICE ./

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Fail the build if the BCC bindings cannot be loaded.
RUN python3 -c "import bcc; print('bcc', bcc.__version__)"

CMD ["python3", "/opt/imds-analyzer/imds_snoop.py"]
