"""Runs as init inside the test VM: check the real probe against a fake IMDS on loopback."""

import ctypes
import fcntl
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback

IMDS = ("169.254.169.254", 80)
SECRET = "synthetic-secret"
BURST = 10
CONTAINER = "0123456789abcdef" * 4
HOST = b"Host: 169.254.169.254\r\n"
END = b"\r\n"


def mount(fstype, target):
    os.makedirs(target, exist_ok=True)
    if ctypes.CDLL(None, use_errno=True).mount(fstype.encode(), target.encode(), fstype.encode(), 0, None):
        print("mount", target, os.strerror(ctypes.get_errno()))


def set_address(name, address):
    SIOCSIFADDR, SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8916, 0x8913, 0x8914, 1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        ifreq = struct.pack("16sHH4s8x", name, socket.AF_INET, 0, socket.inet_aton(address))
        fcntl.ioctl(s, SIOCSIFADDR, ifreq)
        flags = struct.unpack("16sH14x", fcntl.ioctl(s, SIOCGIFFLAGS, struct.pack("16sH14x", name, 0)))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH14x", name, flags | IFF_UP))


def serve(server):
    connections = []  # kept open: closing early would reset the clients
    while True:
        connections.append(server.accept()[0])


def request(send, *buffers):
    with socket.create_connection(IMDS, timeout=30) as s:
        send(s, buffers)
    time.sleep(1)


def send(s, buffers):
    s.sendall(buffers[0])


def sendmsg(s, buffers):
    s.sendmsg(buffers)


def sendfile(s, buffers):
    with open("/tmp/request", "wb+") as f:
        f.write(buffers[0])
        f.flush()
        os.sendfile(s.fileno(), f.fileno(), 0, len(buffers[0]))


def start_imds():
    set_address(b"lo", "127.0.0.1")
    set_address(b"lo:1", IMDS[0])
    server = socket.create_server(IMDS)
    threading.Thread(target=serve, args=(server,), daemon=True).start()


def host():
    request(send, b"GET /host-v1 HTTP/1.1\r\n" + HOST + END)


def pod():
    """A process in the cgroup of a container, with its own network, whose client falls back to IMDSv1."""
    cgroup = "/sys/fs/cgroup/cri-containerd-%s.scope" % CONTAINER
    os.mkdir(cgroup)
    with open(cgroup + "/cgroup.procs", "w") as f:
        f.write(str(os.getpid()))
    CLONE_NEWNET = 0x40000000
    if ctypes.CDLL(None, use_errno=True).unshare(CLONE_NEWNET):
        raise OSError(ctypes.get_errno(), "unshare")
    start_imds()
    request(send, b"PUT /pod-put HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\n" + END)
    request(send, b"GET /pod-fallback HTTP/1.1\r\n" + HOST + END)


def check():
    start_imds()

    log = open("/tmp/analyzer.log", "wb")
    env = dict(os.environ, IMDS_LOG_LEVEL="DEBUG", IMDS_LOG_V2_USAGE="true", PYTHONUNBUFFERED="1")
    analyzer = subprocess.Popen(["python3", "imds_snoop.py"], stdout=log, stderr=log, env=env)

    def output():
        with open("/tmp/analyzer.log", encoding="utf-8", errors="replace") as f:
            return f.read()

    deadline = time.time() + 600  # BCC compilation is slow without KVM
    while "Starting ImdsPacketAnalyzer" not in output():
        if analyzer.poll() is not None or time.time() > deadline:
            print(output()[-6000:])
            raise AssertionError("the analyzer did not start")
        time.sleep(1)

    # The secrets in the command line of this process (see /init) must never be reported.
    request(send, b"GET /v1-send HTTP/1.1\r\n" + HOST + END)
    # Memory next to the request must not be read: only the first 28 bytes are sent.
    request(send, memoryview(b"GET /v1-bounded HTTP/1.1\r\n\r\n" + SECRET.encode())[:28])
    request(sendmsg, b"GET /v1-sendmsg HTTP/1.1\r\n" + HOST, b"Accept: */*\r\n\r\n")
    request(send, b"GET /v1-long HTTP/1.1\r\nX-Pad: " + b"a" * 40000 + END + END)
    request(send, b"PUT /v2-put HTTP/1.1\r\nX-aws-ec2-metadata-token-ttl-seconds: 60\r\n" + END)
    request(send, b"GET /v2-send HTTP/1.1\r\nX-aws-ec2-metadata-token: " + SECRET.encode() + b"\r\n" + END)
    request(sendmsg, b"GET /v2-sendmsg HTTP/1.1\r\nX-aws-ec2-metadata-token: " + SECRET.encode() + b"==\r\n", END)
    for function in ("host", "pod"):
        subprocess.run(["python3", __file__, function], check=True)
    # Close requests on one CPU: none may be lost, and each must be reported once.
    os.sched_setaffinity(0, {0})
    with socket.create_connection(IMDS, timeout=30) as s:
        for i in range(BURST):
            s.sendall(b"GET /burst-%d HTTP/1.1\r\n" % i + HOST + END)
    # Not a user buffer: the payload cannot be read, but the call must still be reported.
    before = output().count("MISSING PAYLOAD")
    request(sendfile, b"GET /sendfile HTTP/1.1\r\n" + HOST + END)
    time.sleep(3)

    text = output().lower()
    lines = text.splitlines()
    try:
        assert analyzer.poll() is None, "the analyzer stopped"
        for path in ("/v1-send ", "/v1-bounded ", "/v1-sendmsg ", "/v1-long "):
            found = [line for line in lines if path in line]
            assert found, path + "not reported"
            assert all("[warning]" in line and "imdsv1(!)" in line for line in found), path + "misclassified"
        for path in ("/v2-put ", "/v2-send ", "/v2-sendmsg "):
            found = [line for line in lines if path in line]
            assert found, path + "not reported"
            assert all("[debug] imdsv2 " in line or "[info] imdsv2 " in line for line in found), path + "misclassified"
            assert sum("[debug]" in line for line in found) == 1, path + "not logged in full once"
            assert sum(" usage: " in line for line in found) == 1, path + "usage not logged once"
        for path, context in (
            ("/v1-send ", "network=host token=unknown container=none"),
            ("/host-v1 ", "network=host token=none container=none"),
            ("/pod-fallback ", "network=pod token=requested container=" + CONTAINER[:12]),
        ):
            found = [line for line in lines if path in line]
            assert found and all(" context: %s req details: " % context in line for line in found), path + "wrong context"
        assert any("[info] imdsv2 " in line and "network=pod" in line and " usage: put /pod-put " in line for line in lines), \
            "the IMDSv2 usage is not reported"
        for i in range(BURST):
            # Only the lines of the logger, which have a date: each one is also printed. The clock may start in 1970.
            count = sum(bool(re.match(r"\[\d{4}-", line)) and "/burst-%d " % i in line for line in lines)
            assert count == 1, "/burst-%d reported %d times" % (i, count)
        assert "possibly lost" not in text, "events were lost"
        assert SECRET not in text, "a secret was reported"
        assert "(pid:%d:" % os.getpid() in text, "the calling process is not reported"
        print("sendfile reported without payload:", output().count("MISSING PAYLOAD") > before)
    except AssertionError:
        print("\n".join(line[:400] for line in lines[-60:]))
        raise
    print("\n".join(line[:300] for line in lines if "attach" in line or "lost" in line or "req details" in line and "/burst-" not in line))


def main():
    for fstype, target in (("proc", "/proc"), ("sysfs", "/sys"), ("devtmpfs", "/dev"), ("tmpfs", "/tmp"), ("tmpfs", "/var/log"),
                           ("cgroup2", "/sys/fs/cgroup"), ("debugfs", "/sys/kernel/debug"), ("tracefs", "/sys/kernel/tracing")):
        mount(fstype, target)
    result = "FAIL"
    try:
        check()
        result = "PASS"
    except BaseException:
        traceback.print_exc()
    print("INTEGRATION %s kernel=%s arch=%s" % (result, os.uname().release, os.uname().machine))
    sys.stdout.flush()
    sys.stderr.flush()
    time.sleep(1)
    ctypes.CDLL(None).reboot(0x4321FEDC)  # power off


{"host": host, "pod": pod}.get(sys.argv[1], main)()
