// Exercise the kernel verifier only. No interfaces, pins or live maps are used.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <string.h>

enum { VERIFIER_STATS = 4, BPF_STACK_LIMIT = 512 };

// The '+' list contains individual frames, including siblings. Only the
// kernel's 'max' accounts for call paths and per-frame alignment.
static void print_stack(const char *log, const char *prefix)
{
    const char *line = strstr(log, "stack depth ");
    unsigned int main_depth, peak;
    if (!line || sscanf(line, "stack depth %u", &main_depth) != 1)
    {
        printf(" %sstack=unavailable", prefix);
        return;
    }
    printf(" %smain_frame=%uB", prefix, main_depth);
    const char *end = strchr(line, '\n');
    const char *max = strstr(line, " max ");
    if (max && (!end || max < end) && sscanf(max, " max %u", &peak) == 1 &&
        peak >= main_depth && peak <= BPF_STACK_LIMIT)
        printf(" %sstack=%u/%uB (%uB left)", prefix, peak, BPF_STACK_LIMIT, BPF_STACK_LIMIT - peak);
    else
        printf(" %sstack_peak=unavailable", prefix);
}

static int verify(const char *path)
{
    struct bpf_object *obj = bpf_object__open_file(path, NULL);
    if (libbpf_get_error(obj)) return 1;
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "xdp_prog_main");
    struct bpf_program *sockops = bpf_object__find_program_by_name(obj, "xdpfw_sockops");
    struct bpf_program *udp_tx = bpf_object__find_program_by_name(obj, "xdpfw_udp_tx");
    struct bpf_prog_info info = {0};
    __u32 size = sizeof(info);
    char log[65536] = {0};
    char sockops_log[16384] = {0};
    char udp_tx_log[16384] = {0};
    int failed = !prog || bpf_program__set_log_buf(prog, log, sizeof(log)) ||
                 bpf_program__set_log_level(prog, VERIFIER_STATS) ||
                 bpf_program__set_type(prog, BPF_PROG_TYPE_XDP) ||
                 bpf_program__set_flags(prog, BPF_F_XDP_HAS_FRAGS) ||
                 (sockops && (bpf_program__set_log_buf(sockops, sockops_log, sizeof(sockops_log)) ||
                              bpf_program__set_log_level(sockops, VERIFIER_STATS))) ||
                 (udp_tx && (bpf_program__set_log_buf(udp_tx, udp_tx_log, sizeof(udp_tx_log)) ||
                             bpf_program__set_log_level(udp_tx, VERIFIER_STATS))) ||
                 bpf_object__load(obj) ||
                 bpf_obj_get_info_by_fd(bpf_program__fd(prog), &info, &size);
    if (failed)
        fprintf(stderr, "%s%s%s[FAIL] %s could not be loaded or inspected\n", log, sockops_log, udp_tx_log, path);
    else
    {
        printf("[OK] %s", path);
        if (info.verified_insns)
            printf(" verified_insns=%u (%.2f%% left against 1M)",
                   info.verified_insns, 100.0 - info.verified_insns / 10000.0);
        else
            printf(" verifier count unavailable");
        // Translated BPF slots and native code size describe the loaded
        // program. verified_insns above counts work done by the verifier.
        if (info.xlated_prog_len)
            printf(" xlated_slots=%u", (unsigned)(info.xlated_prog_len / sizeof(struct bpf_insn)));
        if (info.jited_prog_len)
            printf(" jit_bytes=%u", info.jited_prog_len);
        print_stack(log, "");
        if (sockops)
        {
            struct bpf_prog_info so_info = {0};
            __u32 so_size = sizeof(so_info);
            if (!bpf_obj_get_info_by_fd(bpf_program__fd(sockops), &so_info, &so_size))
                printf(" sockops_insns=%u", so_info.verified_insns);
            print_stack(sockops_log, "sockops_");
        }
        if (udp_tx)
        {
            struct bpf_prog_info tx_info = {0};
            __u32 tx_size = sizeof(tx_info);
            if (!bpf_obj_get_info_by_fd(bpf_program__fd(udp_tx), &tx_info, &tx_size))
                printf(" udp_tx_insns=%u", tx_info.verified_insns);
            print_stack(udp_tx_log, "udp_tx_");
        }
        putchar('\n');
    }
    bpf_object__close(obj);
    return failed;
}

int main(int argc, char **argv)
{
    int failed = argc < 2;
    for (int i = 1; i < argc; i++) failed |= verify(argv[i]);
    return failed;
}
