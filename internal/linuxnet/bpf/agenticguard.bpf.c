#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define AF_INET6 10
#define IPPROTO_TCP 6

struct agenticguard_config {
    __u32 enabled;
    __u32 self_pid;
    __u16 intercept_port;
    __u16 pad;
};

struct agenticguard_origin {
    __u8 family;
    __u8 pad;
    __u16 port;
    __u8 address[16];
    __u32 pid;
    __u32 pad2;
};

struct agenticguard_flow_key {
    __u32 address;
    __u16 port;
    __u16 pad;
};

struct agenticguard_lpm_v4 {
    __u32 prefixlen;
    __u8 address[4];
};

struct agenticguard_lpm_v6 {
    __u32 prefixlen;
    __u8 address[16];
};

struct agenticguard_endpoint_v4 {
    __u32 address;
    __u16 port;
    __u16 pad;
};

#define MAP(name, kind, entries, key_type, value_type) \
    struct { \
        __uint(type, kind); \
        __uint(max_entries, entries); \
        __type(key, key_type); \
        __type(value, value_type); \
    } name SEC(".maps")

MAP(configuration, BPF_MAP_TYPE_ARRAY, 1, __u32, struct agenticguard_config);
MAP(by_cookie, BPF_MAP_TYPE_LRU_HASH, 65536, __u64, struct agenticguard_origin);
MAP(by_port, BPF_MAP_TYPE_LRU_HASH, 65536, struct agenticguard_flow_key, struct agenticguard_origin);
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct agenticguard_lpm_v4);
    __type(value, __u8);
} management_v4_map SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct agenticguard_lpm_v6);
    __type(value, __u8);
} management_v6_map SEC(".maps");
MAP(local_proxy_v4_map, BPF_MAP_TYPE_HASH, 4096, struct agenticguard_endpoint_v4, __u8);

static __always_inline int exempt_port(__u16 port_host)
{
    return port_host == 22 || port_host == 3389;
}

static __always_inline int special_v4(__u32 address_host)
{
    __u32 first = address_host >> 24;
    __u32 second = (address_host >> 16) & 0xff;
    if (first == 0 || first == 127 || first >= 224) return 1;
    if (first == 169 && second == 254) return 1;
    return 0;
}

static __always_inline int special_v6(const __u32 address[4])
{
    __u32 ip0 = bpf_ntohl(address[0]);
    if (ip0 == 0 && address[1] == 0 && address[2] == 0) {
        __u32 last = bpf_ntohl(address[3]);
        return last == 0 || last == 1;
    }
    if ((ip0 & 0xff000000) == 0xff000000) return 1;
    if ((ip0 & 0xffc00000) == 0xfe800000) return 1;
    if (ip0 == 0x0000ffff) {
        __u32 ip4 = bpf_ntohl(address[3]);
        return special_v4(ip4);
    }
    return 0;
}

static __always_inline int is_management_v4(__be32 address)
{
    struct agenticguard_lpm_v4 key = {};
    key.prefixlen = 32;
    __builtin_memcpy(key.address, &address, 4);
    return bpf_map_lookup_elem(&management_v4_map, &key) != 0;
}

static __always_inline int is_management_v6(const __u32 address[4])
{
    struct agenticguard_lpm_v6 key = {};
    key.prefixlen = 128;
    __builtin_memcpy(key.address, address, 16);
    return bpf_map_lookup_elem(&management_v6_map, &key) != 0;
}

static __always_inline int is_local_proxy_v4(__be32 address, __u16 port_host)
{
    struct agenticguard_endpoint_v4 key = {};
    key.address = address;
    key.port = port_host;
    return bpf_map_lookup_elem(&local_proxy_v4_map, &key) != 0;
}

static __always_inline struct agenticguard_config *current_config(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&configuration, &key);
}

static __always_inline int enabled_for(struct agenticguard_config *config, __u16 port_host)
{
    if (!config || !config->enabled || exempt_port(port_host)) return 0;
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    return pid != 0 && pid != config->self_pid;
}

static __always_inline void redirect_v4(struct bpf_sock_addr *ctx, __u16 port)
{
    ctx->user_ip4 = bpf_htonl(0x7f000001);
    ctx->user_port = bpf_htons(port);
}

static __always_inline void redirect_v6(struct bpf_sock_addr *ctx, __u16 port)
{
    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = bpf_htonl(0x0000ffff);
    ctx->user_ip6[3] = bpf_htonl(0x7f000001);
    ctx->user_port = bpf_htons(port);
}

SEC("cgroup/connect4")
int agenticguard_connect4(struct bpf_sock_addr *ctx)
{
    if (ctx->protocol != IPPROTO_TCP) return 1;
    __u16 port_host = bpf_ntohs(ctx->user_port);
    struct agenticguard_config *config = current_config();
    if (!enabled_for(config, port_host) ||
        is_management_v4(ctx->user_ip4) ||
        (special_v4(bpf_ntohl(ctx->user_ip4)) &&
            !is_local_proxy_v4(ctx->user_ip4, port_host))) return 1;

    struct agenticguard_origin origin = {};
    origin.family = AF_INET;
    origin.port = port_host;
    origin.pid = bpf_get_current_pid_tgid() >> 32;
    __builtin_memcpy(origin.address + 12, &ctx->user_ip4, 4);
    __u64 cookie = bpf_get_socket_cookie(ctx);
    bpf_map_update_elem(&by_cookie, &cookie, &origin, BPF_ANY);
    redirect_v4(ctx, config->intercept_port);
    return 1;
}

SEC("cgroup/connect6")
int agenticguard_connect6(struct bpf_sock_addr *ctx)
{
    if (ctx->protocol != IPPROTO_TCP) return 1;
    __u16 port_host = bpf_ntohs(ctx->user_port);
    __u32 ip6[4] = {ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3]};
    struct agenticguard_config *config = current_config();
    if (!enabled_for(config, port_host) ||
        special_v6(ip6) ||
        is_management_v6(ip6)) return 1;

    struct agenticguard_origin origin = {};
    origin.family = AF_INET6;
    origin.port = port_host;
    origin.pid = bpf_get_current_pid_tgid() >> 32;
    __builtin_memcpy(origin.address, ip6, 16);
    __u64 cookie = bpf_get_socket_cookie(ctx);
    bpf_map_update_elem(&by_cookie, &cookie, &origin, BPF_ANY);
    redirect_v6(ctx, config->intercept_port);
    return 1;
}

SEC("sockops")
int agenticguard_sockops(struct bpf_sock_ops *ctx)
{
    if (ctx->op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB) return 1;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct agenticguard_origin *origin = bpf_map_lookup_elem(&by_cookie, &cookie);
    if (!origin) return 1;

    struct agenticguard_flow_key key = {};
    key.address = ctx->local_ip4;
    key.port = ctx->local_port;
    if (ctx->family == AF_INET6 && ctx->local_ip6[0] == 0 && ctx->local_ip6[1] == 0 &&
        ctx->local_ip6[2] == bpf_htonl(0x0000ffff)) {
        key.address = ctx->local_ip6[3];
    }
    bpf_map_update_elem(&by_port, &key, origin, BPF_ANY);
    return 1;
}

char LICENSE[] SEC("license") = "GPL";
