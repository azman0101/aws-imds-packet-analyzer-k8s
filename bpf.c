// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wduplicate-decl-specifier"  // for now we acknowledge the kernel 6.12+ warnings

#include <uapi/linux/ptrace.h>
#include <bcc/proto.h>
#include <linux/sched.h>

// Forward declarations to fix kernel 6.12+ compatibility
struct bpf_wq;
struct bpf_rb_root;
struct bpf_rb_node;
struct bpf_refcount;

// Local change: part of the UAPI since kernel 6.18, but BCC compiles with its own, older, copy of linux/bpf.h
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
struct bpf_task_work {
  __u64 __opaque;
} __attribute__((aligned(8)));
#endif

#include <net/sock.h>
#include <linux/cgroup.h>

#pragma clang diagnostic pop

#define IP_169_254_169_254 0xFEA9FEA9

#define MAX_PKT 31*1024
struct imds_http_data_t {
    u32 pid[4];
    // i could not get 2d type conversion right in python, so...
    char comm[TASK_COMM_LEN];
    char parent_comm[TASK_COMM_LEN];
    char gparent_comm[TASK_COMM_LEN];
    char ggparent_comm[TASK_COMM_LEN];
    u32 pkt_size;
    char pkt[MAX_PKT];
    u32 contains_payload;
    // Local change: context of the call, see get_context() in imds_snoop.py
    u32 netns;
    u64 start_time;
    char cgroup[128];
};
BPF_PERF_OUTPUT(imds_events);

// single element per-cpu array to hold the current event off the stack
BPF_PERCPU_ARRAY(imds_http_data,struct imds_http_data_t,1);

int trace_sock_sendmsg(struct pt_regs *ctx)
{
    // stash the sock ptr for lookup on return
    // only if it is imds traffic
    struct socket *skt = (struct socket *)PT_REGS_PARM1(ctx);
    struct sock *sk = skt->sk;
    if (sk->__sk_common.skc_daddr == IP_169_254_169_254) {
        struct msghdr *msghdr = (struct msghdr *)PT_REGS_PARM2(ctx);
        u32 zero = 0;

        // pull in details
        u32 daddr = sk->__sk_common.skc_daddr;
        u16 dport = sk->__sk_common.skc_dport;

        struct imds_http_data_t *data = imds_http_data.lookup(&zero);

        if (!data) // this should never happen, just making the verifier happy
          return 0;

        // Local change: locate the first user buffer from the iterator type, and never read past the data being sent.
        // Anything that is not a plain user buffer (e.g. ITER_BVEC) is reported as an event without payload.
        const void *base = 0;
        u64 len = msghdr->msg_iter.count;

        if (!len) {
          return 0;
        }

        #if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
        if (msghdr->msg_iter.iter_type == ITER_UBUF) {
          base = msghdr->msg_iter.ubuf + msghdr->msg_iter.iov_offset;
        }
        #endif
        if (msghdr->msg_iter.iter_type == ITER_IOVEC) {
          // iter_iov_len is an inline function since kernel 6.17, iter_iov_addr is still a macro
          #if defined(iter_iov) || defined (iter_iov_len) || defined(iter_iov_addr)
          const struct iovec * iov = msghdr->msg_iter.__iov;
          #else
          const struct iovec * iov = msghdr->msg_iter.iov;
          #endif
          u64 offset = msghdr->msg_iter.iov_offset;
          u64 iovlen = iov->iov_len - offset;
          base = iov->iov_base + offset;
          if (len > iovlen) {
            len = iovlen;
          }
        }
        if (len > MAX_PKT) {
          len = MAX_PKT;
        }

        // The per-cpu buffer is reused: always overwrite the previous event's status.
        data->pkt_size = 0;
        data->contains_payload = 0;
        // A failed read is still reported, without payload: dropping it would hide the call.
        if (base && len && bpf_probe_read_user(data->pkt, len, base) == 0) {
          data->pkt_size = len;
          data->contains_payload = data->pkt[0] != '\0';
        }

        struct task_struct *t = (struct task_struct *)bpf_get_current_task();
        data->pid[0] = t->tgid;
        // Local change: the network namespace of the socket, and the identity of the process and of its container
        data->netns = sk->__sk_common.skc_net.net->ns.inum;
        data->start_time = t->group_leader->start_time;
        data->cgroup[0] = '\0';
        bpf_probe_read_kernel_str(data->cgroup, sizeof(data->cgroup), t->cgroups->dfl_cgrp->kn->name);
        bpf_probe_read(data->comm, TASK_COMM_LEN, t->comm);
        // loops not supported in bpf
        if (t->real_parent) {
          struct task_struct *parent = t->real_parent;
          data->pid[1] = parent->tgid;
          bpf_probe_read(data->parent_comm, TASK_COMM_LEN, parent->comm);
          if (parent->real_parent) {
            struct task_struct *gparent = parent->real_parent;
            data->pid[2] = gparent->tgid;
            bpf_probe_read(data->gparent_comm, TASK_COMM_LEN, gparent->comm);
            if (gparent->real_parent) {
              struct task_struct *ggparent = gparent->real_parent;
              bpf_probe_read(data->ggparent_comm, TASK_COMM_LEN, ggparent->comm);
              data->pid[3] = ggparent->tgid;
            }
          }
        }


        imds_events.perf_submit(ctx, data, sizeof(struct imds_http_data_t));
    }

   return 0;

}
