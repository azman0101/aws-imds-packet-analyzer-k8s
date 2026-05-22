FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive

# Install build dependencies.
RUN apt-get update && apt-get install -y \
    bison build-essential cmake flex git libedit-dev \
    libllvm14 llvm-14-dev libclang-14-dev python3 python3-dev zlib1g-dev \
    libelf-dev libfl-dev python3-distutils python3-setuptools \
    zip ca-certificates wget gnupg2 && \
    apt-get clean && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /home/ubuntu

# Build and install BCC
RUN git clone https://github.com/iovisor/bcc.git /home/ubuntu/bcc && \
    mkdir -p /home/ubuntu/bcc/build && cd /home/ubuntu/bcc/build && \
    # configure and build bcc; provide PYTHON_CMD so CMake builds python bindings
    cmake .. -DCMAKE_INSTALL_PREFIX=/usr -DPYTHON_CMD=python3 -DBUILD_TESTS=OFF && \
    cmake --build . --parallel "$(nproc)" && \
    cmake --install . && \
    # cleanup source to reduce image size
    cd /home/ubuntu && rm -rf /home/ubuntu/bcc

# Clone the analyzer tool
RUN git clone https://github.com/aws/aws-imds-packet-analyzer.git /home/ubuntu/aws-imds-packet-analyzer

# Environment for runtime
ENV LD_PRELOAD=/usr/lib/libbcc.so.0
ENV PYTHONPATH=/usr/lib/python3/dist-packages

WORKDIR /home/ubuntu/aws-imds-packet-analyzer

# Default command: run the analyzer script
CMD ["python3", "/home/ubuntu/aws-imds-packet-analyzer/src/imds_snoop.py"]
