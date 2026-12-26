#pragma once

#include <common/all.h>

#include <string.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>

#include <string.h>
#include <ctype.h>

#include <sys/sysinfo.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <getopt.h>

struct ip_range
{
    u32 ip;
    u8 cidr;
    unsigned int success;
} typedef ip_range_t;

struct ip6_range
{
    u8 ip[16];
    u8 cidr;
    unsigned int success;
} typedef ip6_range_t;

struct port_range
{
    unsigned int success;
    u16 min;
    u16 max;
} typedef port_range_t;

extern volatile sig_atomic_t cont;

#define LOCAL_PORT_RANGE_PROC_PATH "/proc/sys/net/ipv4/ip_local_port_range"
#define TCP_TIMESTAMPS_PROC_PATH   "/proc/sys/net/ipv4/tcp_timestamps"
#define TCP_TW_REUSE_PROC_PATH     "/proc/sys/net/ipv4/tcp_tw_reuse"

void print_help_menu();
void hdl_signal(int code);
ip_range_t parse_ip_range(const char* ip);
ip6_range_t parse_ip6_range(const char* ip);
int is_valid_drop_range(const char* ip);
const char* get_protocol_str_by_id(int id);
void print_tool_info();
u64 get_boot_nano_time();
u64 get_monotonic_ms(void);
port_range_t parse_port_range(const char* range_str);
int read_local_port_range(const char* path, u16* min_port, u16* max_port);
int read_sysctl_int(const char* path, int* value);

int lock_policy(void);
int try_lock_policy(void);
int cli_option(int argc, char **argv, const char *shorts, const struct option *options);
s64 cli_number(const char *arg, s64 min, s64 max);
void cli_invalid(const char *arg) __attribute__((noreturn));
