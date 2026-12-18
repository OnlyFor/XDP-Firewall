// Exercise the kernel verifier only. No interfaces, pins or live maps are used.
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>

static int verify(const char *path)
{
    struct bpf_object *obj = bpf_object__open_file(path, NULL);
    if (libbpf_get_error(obj)) return 1;
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "xdp_prog_main");
    struct bpf_prog_info info = {0};
    __u32 size = sizeof(info);
    int failed = !prog || bpf_program__set_type(prog, BPF_PROG_TYPE_XDP) ||
                 bpf_program__set_flags(prog, BPF_F_XDP_HAS_FRAGS) ||
                 bpf_object__load(obj) ||
                 bpf_obj_get_info_by_fd(bpf_program__fd(prog), &info, &size);
    if (failed)
        fprintf(stderr, "[FAIL] %s could not be loaded or inspected\n", path);
    else if (!info.verified_insns)
        printf("[OK] %s loaded, verifier count unavailable\n", path);
    else
        printf("[OK] %s verified_insns=%u (%.2f%% left against 1M)\n",
               path, info.verified_insns, 100.0 - info.verified_insns / 10000.0);
    bpf_object__close(obj);
    return failed;
}

int main(int argc, char **argv)
{
    int failed = argc < 2;
    for (int i = 1; i < argc; i++) failed |= verify(argv[i]);
    return failed;
}
