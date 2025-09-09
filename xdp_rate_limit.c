#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
//#include <linux/bpf.h>
#include <linux/if_ether.h>

// Map to store source IP state (per-CPU)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, 1 << 20); // ~1 million entries
    __type(key, __u32);
    __type(value, struct src_info);
} src_map SEC(".maps");

struct src_info {
    __u64 last_time;
    __u32 count;
    __u32 conn_count;
};

// Configurable rate/connection limits (updated from userspace)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct rate_config);
} config_map SEC(".maps");

struct rate_config {
    __u32 tcp_pps;
    __u32 tcp_burst;
    __u32 udp_pps;
    __u32 udp_burst;
    __u32 max_connections;
};

// Default values — can be overridden from userspace
struct rate_config default_cfg = {
    .tcp_pps = 2000,
    .tcp_burst = 5000,
    .udp_pps = 50,
    .udp_burst = 50,
    .max_connections = 64
};

// Use this key-zero trick to load default config
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(struct rate_config));
    __uint(max_entries, 1);
    struct rate_config (*values)[1];  // Pointer to array of values
} init_config SEC(".maps") = {
    .values = (struct rate_config[1]) {  // Cast to array type
        [0] = { 
            .tcp_pps = 2000,
            .tcp_burst = 5000,
            .udp_pps = 50,
            .udp_burst = 50,
            .max_connections = 64
        }
    }
}; 


//init_config SEC(".maps") = {
  //  .values = { [0] = { .tcp_pps = 2000, .tcp_burst = 5000, .udp_pps = 50, .udp_burst = 50, .max_connections = 64 } }
//};

SEC("xdp")
int xdp_rate_limit(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if (data + sizeof(*eth) > data_end)
        return XDP_PASS;

    if (eth->h_proto != htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = data + sizeof(*eth);
    if (data + sizeof(*ip) > data_end)
        return XDP_PASS;

    struct udphdr *udp = NULL;
    struct tcphdr *tcp = NULL;

    if (ip->protocol == IPPROTO_UDP) {
        udp = data + sizeof(*eth) + ip->ihl * 4;
        if (data + sizeof(*udp) > data_end)
            return XDP_PASS;
    } else if (ip->protocol == IPPROTO_TCP) {
        tcp = data + sizeof(*eth) + ip->ihl * 4;
        if (data + sizeof(*tcp) > data_end)
            return XDP_PASS;

        if (!(tcp->syn && !tcp->ack)) {
            return XDP_PASS;
        }
    } else {
        return XDP_PASS;
    }

    // Get current config (from user-space or defaults)
    __u32 key_zero = 0;
    struct rate_config *cfg = bpf_map_lookup_elem(&config_map, &key_zero);

    if (!cfg) {
        // Fallback to default values
        cfg = bpf_map_lookup_elem(&init_config, &key_zero);
        if (!cfg)
            return XDP_PASS;
    }

    __u32 pps_limit = 0;
    __u32 burst_limit = 0;

    if (ip->protocol == IPPROTO_UDP) {
        pps_limit = cfg->udp_pps;
        burst_limit = cfg->udp_burst;
    } else if (ip->protocol == IPPROTO_TCP) {
        pps_limit = cfg->tcp_pps;
        burst_limit = cfg->tcp_burst;
    } else {
        return XDP_PASS;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 curr_sec = now / 1000000000;

    __u32 src_ip = ip->saddr;

    // Lookup source in map
    struct src_info *info = bpf_map_lookup_elem(&src_map, &src_ip);
    if (!info) {
        struct src_info new_info = { .last_time = curr_sec, .count = 1 };
        if (ip->protocol == IPPROTO_TCP) {
            new_info.conn_count = 1;
        }
        bpf_map_update_elem(&src_map, &src_ip, &new_info, BPF_ANY);
        return XDP_PASS;
    }

    // Reset every second
    if (curr_sec - info->last_time >= 1) {
        info->last_time = curr_sec;
        info->count = 1;
        if (ip->protocol == IPPROTO_TCP) {
            info->conn_count = 1;
        }
        bpf_map_update_elem(&src_map, &src_ip, info, BPF_EXIST);
        return XDP_PASS;
    }

    info->count += 1;
    if (ip->protocol == IPPROTO_TCP) {
        info->conn_count += 1;
    }

    bpf_map_update_elem(&src_map, &src_ip, info, BPF_EXIST);

    // Drop if over UDP/TCP rate limit
    if (info->count > burst_limit)
        return XDP_DROP;

    // Drop if too many TCP connections
    if (ip->protocol == IPPROTO_TCP && info->conn_count > cfg->max_connections)
        return XDP_DROP;

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
