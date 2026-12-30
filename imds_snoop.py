#!/usr/bin/python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

from bcc import BPF
import collections
import os
import re
import time
import logging
from logging.handlers import RotatingFileHandler
from logging.config import fileConfig

EC_METADATA_TOKEN_ = "x-aws-ec2-metadata-token:"
# The value is matched up to the next separator, whatever it looks like: any local process chooses what it sends.
EC_METADATA_TOKEN_RE = re.compile(re.escape(EC_METADATA_TOKEN_) + r"\s*[^\s,]*")

LOGGING_CONFIG_FILE = "logging.conf"
LOG_IMDS_FOLDER = "/var/log/imds"

# Per CPU, a power of two. An event takes 8 pages, which is also the default size of the whole buffer: with it, the second
# of two close requests was lost.
PERF_BUFFER_PAGES = 128

# Command lines often carry credentials, and only the IMDS token is redacted: they are collected on explicit opt-in only.
LOG_ARGV = os.getenv("IMDS_LOG_ARGV", "false").lower() == "true"

# IMDSv2 calls are only logged at DEBUG level, each time and in full. With this option, one line at INFO level tells that a
# container (or a process of the node) uses a path: enough to know who needs IMDS, without the volume nor the headers.
LOG_V2_USAGE = os.getenv("IMDS_LOG_V2_USAGE", "false").lower() == "true"
V2_USAGE_SECONDS = 3600
MAX_V2_USAGES = 4096
v2_usages = collections.OrderedDict()

CONTAINER_ID_RE = re.compile(r"[0-9a-f]{64}")


def get_host_netns():
    # needs hostPID: process 1 is then the init of the node
    try:
        return os.stat("/proc/1/ns/net").st_ino
    except OSError:
        return None


HOST_NETNS = get_host_netns()
START_TIME = time.clock_gettime_ns(time.CLOCK_MONOTONIC)

# (pid, start time) => "requested" or "used", for the latest processes that sent an IMDSv2 request
MAX_TOKEN_STATES = 4096
token_states = collections.OrderedDict()

# GLOBAL => set logger object as global because initializing the logger in the bpf callback function could
# cause unnecessary overhead
logger = None

"""Check if a IMDS call is a imdsV1/2 call

:param payload: payload of network call
:type payload: str
:returns: is_v2
:rtype is_v2: bool
"""


def check_v2(payload: str, is_debug=False) -> bool:
    if is_debug:
        print(
            "========================================================================"
        )
        print("[DEBUG] Payload being checked: ")
        print(payload, end="\n")
        print(
            "========================================================================"
        )

    IMDSV2_TOKEN_PREFIX = "x-aws-ec2-metadata-token"

    # determine if event was imdsv2 call or not
    is_v2 = False
    if IMDSV2_TOKEN_PREFIX in payload.lower():
        is_v2 = True

    return is_v2


"""Remove every token from the message (the message is lowercased)

:param comms: message that need to be redacted.
:type: str
:returns: redacted message
:rtype: str
"""


def recurseHideToken(comms: str) -> str:
    return EC_METADATA_TOKEN_RE.sub("**token redacted**", comms.lower())


""" get the name of a calling process, with its argv if IMDS_LOG_ARGV=true

:param pid: process id of calling process
:type pid: int
:param proc_name: name of calling process
:type proc_name: str
:returns: proc_info
:rtype proc_info: str
"""


def get_proc_info(pid: int, proc_name: str, is_debug=False) -> str:
    if is_debug:
        print(
            "========================================================================"
        )
        print("[DEBUG] pid: " + str(pid))
    print("proc_name: " + proc_name, end="\n")
    print("========================================================================")

    if not LOG_ARGV:
        return ":" + proc_name

    try:
        cmdline = open("/proc/" + str(pid) + "/cmdline").read()
        proc_info = ":" + proc_name
        proc_info += " argv:" + cmdline.replace("\x00", " ").rstrip()
        return proc_info
    except Exception as e:
        print("Info: ", e)
        error_message = " Unable to get argv information"
        return error_message


""" generate output message per imds network call

:param is_v2: flag to represent whether or not the current event is an imdsv1 or imdsv2 event
:type is_v2: bool
:param event: event object returned by C code into per_buffers -> essentially the imds_http_data_t struct in the C code
:type event: bcc.table
:returns: log_msg
:rtype log_msg: str
"""


def gen_log_msg(is_v2: bool, event) -> str:
    entry_init = "(pid:"
    log_msg = "IMDSv2 " if is_v2 else "IMDSv1(!) "

    log_msg += (
        entry_init
        + str(event.pid[0])
        + get_proc_info(event.pid[0], event.comm.decode(errors="replace"))
        + ")"
    )

    if event.parent_comm and event.pid[1]:
        log_msg += (
            " called by -> "
            + entry_init
            + str(event.pid[1])
            + get_proc_info(event.pid[1], event.parent_comm.decode(errors="replace"))
            + ")"
        )
        if event.gparent_comm and event.pid[2]:
            log_msg += (
                " -> "
                + entry_init
                + str(event.pid[2])
                + get_proc_info(event.pid[2], event.gparent_comm.decode(errors="replace"))
                + ")"
            )
            if event.ggparent_comm and event.pid[3]:
                log_msg += (
                    " -> "
                    + entry_init
                    + str(event.pid[3])
                    + get_proc_info(event.pid[3], event.ggparent_comm.decode(errors="replace"))
                    + ")"
                )

    return log_msg


""" explain why a process made an IMDSv1 call, and where it runs

network: "host" or "pod", only a pod with its own network is limited by the hop limit of the instance.
token: what the process did before this call: "none", "requested" (it never used one: the request probably failed), "used", or
"unknown" for a process older than the analyzer, whose first requests were not seen.
container: start of the container ID, or "none" if the cgroup of the process does not have one.
"""


def get_context(is_v2: bool, event, payload: str) -> str:
    process = (event.pid[0], event.start_time)
    if is_v2:
        if EC_METADATA_TOKEN_ in payload.lower() or token_states.get(process) == "used":
            token_states[process] = "used"
        else:
            token_states[process] = "requested"
        token_states.move_to_end(process)
        if len(token_states) > MAX_TOKEN_STATES:
            token_states.popitem(last=False)
    token = token_states.get(process) or ("unknown" if event.start_time < START_TIME else "none")

    network = "unknown"
    if HOST_NETNS:
        network = "host" if event.netns == HOST_NETNS else "pod"
    container = CONTAINER_ID_RE.search(event.cgroup.decode(errors="replace"))
    return " Context: network={} token={} container={}".format(
        network, token, container[0][:12] if container else "none"
    )


""" tell if an IMDSv2 usage was not logged in the last hour

:param usage: what identifies the usage
:type usage: tuple
"""


def is_new_v2_usage(usage) -> bool:
    now = time.monotonic()
    if usage in v2_usages and now - v2_usages[usage] < V2_USAGE_SECONDS:
        return False
    v2_usages[usage] = now
    v2_usages.move_to_end(usage)
    if len(v2_usages) > MAX_V2_USAGES:
        v2_usages.popitem(last=False)
    return True


def print_imds_event(cpu, data, size):
    # let bcc generate the data structure from C declaration automatically given the eBPF event reference (int) -> essentially
    # generates the imds_http_data_t struct in the C code as a bcc.table object
    event = b["imds_events"].event(data)
    """event object
  :attribute pid: stores pids of calling processes in the communication chain (4 pids)
  :type pid: int array[4] (u32 ints)
  :attribute comm: communication process name
  :type comm: bytes (specific encoding unknown)
  :attribute parent_comm: communication process name (parent)
  :type parent_comm: bytes (specific encoding unknown)
  :attribute gparent_comm: communication process name (grand-parent)
  :type gparent_comm: bytes (specific encoding unknown)
  :attribute ggparent_comm: communication process name (great-grand-parent)
  :type parent_comm: bytes (specific encoding unknown)
  :attribute pkt_size: size packet request
  :type pkt_size: int (u32)
  :attribute pkt: the data payload contained in a network request of request
  :type pkt: bytes (specific encoding unknown)
  :attribute contains_payload: flag to indicate if the event has a viable payload to analyze or not
  :type contains_payload: int (u32)
  """
    # pass whatever data bcc has captured as the event payload to test IMDSv1/2?
    # the payload is arbitrary bytes: a strict decode would raise and lose the event
    payload = event.pkt[: event.pkt_size].decode(errors="replace")
    is_v2 = check_v2(payload)
    # generate information string to be logged
    context = get_context(is_v2, event, payload)
    log_msg = gen_log_msg(is_v2, event) + context
    if is_v2 and LOG_V2_USAGE and logger:
        lines = payload.splitlines()
        request_line = lines[0].split("?")[0].removesuffix(" HTTP/1.1")
        user_agent = next((line for line in lines if line.lower().startswith("user-agent:")), "")
        if is_new_v2_usage((event.comm, context, request_line, user_agent)):
            logger.info(recurseHideToken(log_msg + " Usage: " + request_line + " HTTP/1.1, " + user_agent))
    log_msg = log_msg + " Req details: " + ", ".join(payload.splitlines())
    log_msg = recurseHideToken(log_msg)
    # We only want to output IMDSv1 usage. Skip IMDSv2 events entirely.
    if is_v2:
        # Log IMDSv2 events at DEBUG level (do not print to stdout), then ignore
        if logger:
            logger.debug(log_msg)
        return

    # At this point it's IMDSv1 (or unclassified). Handle logging/printing as before.
    if event.contains_payload:
        # IMDSv1 identifiable trace -> log as warning to highlight insecure usage
        if logger:
            logger.warning(log_msg)
        print("[WARNING] " + log_msg, end="\n")
    else:
        # unidentifiable call -> needs further attention -> hence log at error level
        log_msg = "{MISSING PAYLOAD} " + log_msg
        if logger:
            logger.error(log_msg)
        print("[ERROR] " + log_msg, end="\n")


if __name__ == "__main__":
    if os.geteuid() != 0:
        exit("You need to have root privileges to run this script.")

    # create and lock down the logging folder, since root is running the trace, only root can view the log
    if not os.path.exists(LOG_IMDS_FOLDER):
        os.makedirs(LOG_IMDS_FOLDER)

    st = os.stat(LOG_IMDS_FOLDER)
    if bool(st.st_mode & 0o00077):
        print(
            "Setting log folder to root RW access only, permission was: "
            + str(oct(st.st_mode & 0o00777))
        )
        os.chmod(LOG_IMDS_FOLDER, 0o600)  # only user RW needed.

    # initialize logger
    # Default level, can be overridden by IMDS_LOG_LEVEL env var
    env_level = os.getenv("IMDS_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, env_level, logging.INFO)
    c_format = logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s")
    if os.path.exists(LOGGING_CONFIG_FILE):
        print("Using config file as one was provided.")
        fileConfig(LOGGING_CONFIG_FILE)
        logger = logging.getLogger()
    else:  # No config file is preferred as we want to ensure the locked down folder is used.
        print("Logging to /var/log/imds/imds-trace.log")
        logger = logging.getLogger()
        c_handler = RotatingFileHandler(
            "/var/log/imds/imds-trace.log", "a", 1048576, 5, "UTF-8"
        )
        logger.setLevel(level)
        c_handler.setFormatter(c_format)
        # ensure handler level matches the configured global level
        c_handler.setLevel(level)
        logger.addHandler(c_handler)
    # Also add a StreamHandler so logs appear in container stdout/stderr (useful for `kubectl logs`)
    s_handler = logging.StreamHandler()
    s_handler.setFormatter(c_format)
    s_handler.setLevel(level)
    logger.addHandler(s_handler)
    # Avoid double logging if root logger propagates
    logger.propagate = False

    # initialize BPF
    b = BPF("bpf.c")
    # Instruments the kernel function event() using kernel dynamic tracing of the function entry, and attaches our C
    # defined function name() to be called when the kernel function is called.
    #
    # kernel update https://github.com/torvalds/linux/commit/81d03e2518945c4bc7b9a7b3f1935203954bf3ba cause the event to not fire, trying previous implementation now in `__sock_sendmsg`
    # security_socket_sendmsg comes first: every send goes through it. The others are fallbacks. They call each other,
    # so attaching more than one would report the same request several times.
    event_list = [
        "security_socket_sendmsg",
        "__sock_sendmsg",
        "sock_sendmsg",
        "sock_sendmsg_nosec",
    ]
    attached = False
    for event in event_list:
        try:
            b.attach_kprobe(event=event, fn_name="trace_sock_sendmsg")
            attached = True
            logger.info("Attached kprobe to {}.".format(event))
            break
        except Exception:
            logger.info(
                "Cannot attach kprobe to {}, it depends on your kernels.".format(event)
            )
    if not attached:
        # Without any probe nothing would ever be reported: fail instead of looking healthy.
        exit("No kprobe could be attached, IMDS calls cannot be traced on this kernel.")

    # This operates on a table as defined in BPF via BPF_PERF_OUTPUT() [Defined in C code as imds_events, line 32], and
    # associates the callback Python function to be called when data is available in the perf ring buffer.
    b["imds_events"].open_perf_buffer(
        print_imds_event, page_cnt=PERF_BUFFER_PAGES
    )

    # header
    print("Starting ImdsPacketAnalyzer...")
    print(
        "Output format: Info Level:[INFO/ERROR...] IMDS version:[IMDSV1/2?] (pid:[pid]:[process name]) -> repeats 3 times for parent process"
    )

    # filter and format output
    while 1:
        # Read messages from kernel pipe
        try:
            # This polls from all open perf ring buffers, calling the callback function that was provided when calling
            # open_perf_buffer for each entry.
            b.perf_buffer_poll()
        except ValueError:
            # Ignore messages from other tracers
            print("ValueError here")
            continue
        except KeyboardInterrupt:
            exit()
