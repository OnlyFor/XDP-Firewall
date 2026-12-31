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
    struct {
        const char *name, *prefix;
        struct bpf_program *prog;
        char log[16384];
    } hooks[] = {
        {"xdpfw_sockops", "sockops_", NULL, {0}},
        {"xdpfw_udp_tx", "udp_tx_", NULL, {0}},
        {"xdpfw_udp_rx", "udp_rx_", NULL, {0}},
        {"xdpfw_udp_new", "udp_new_", NULL, {0}},
    };
    const size_t count = sizeof(hooks) / sizeof(*hooks);
    struct bpf_prog_info info = {0};
    __u32 size = sizeof(info);
    char log[65536] = {0};
    int failed = !prog || bpf_program__set_log_buf(prog, log, sizeof(log)) ||
                 bpf_program__set_log_level(prog, VERIFIER_STATS) ||
                 bpf_program__set_type(prog, BPF_PROG_TYPE_XDP) ||
                 bpf_program__set_flags(prog, BPF_F_XDP_HAS_FRAGS);
    for (size_t i = 0; !failed && i < count; i++)
    {
        struct bpf_program *p = bpf_object__find_program_by_name(obj, hooks[i].name);
        hooks[i].prog = p;
        if (p) failed = bpf_program__set_log_buf(p, hooks[i].log, sizeof(hooks[i].log)) ||
                        bpf_program__set_log_level(p, VERIFIER_STATS);
    }
    failed = failed || bpf_object__load(obj) ||
                 bpf_obj_get_info_by_fd(bpf_program__fd(prog), &info, &size);
    if (failed)
    {
        fputs(log, stderr);
        for (size_t i = 0; i < count; i++) fputs(hooks[i].log, stderr);
        fprintf(stderr, "[FAIL] %s could not be loaded or inspected\n", path);
    }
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
        for (size_t i = 0; i < count; i++)
        {
            if (!hooks[i].prog) continue;
            struct bpf_prog_info hook_info = {0};
            __u32 len = sizeof(hook_info);
            if (!bpf_obj_get_info_by_fd(bpf_program__fd(hooks[i].prog), &hook_info, &len))
                printf(" %sinsns=%u", hooks[i].prefix, hook_info.verified_insns);
            print_stack(hooks[i].log, hooks[i].prefix);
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
