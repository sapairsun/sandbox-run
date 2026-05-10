#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <ctype.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <sys/prctl.h>
#include <sys/sysmacros.h>

#define DEFAULT_GROUP_PREFIX "sanbox-run"
#define DEFAULT_MEMORY_MAX_BYTES (256ULL * 1024ULL * 1024ULL)
#define DEFAULT_CPU_QUOTA_US 50000ULL
#define DEFAULT_CPU_PERIOD_US 100000ULL
#define DEFAULT_PIDS_MAX 64ULL
#define DEFAULT_FSIZE_MAX_BYTES (64ULL * 1024ULL * 1024ULL)
#define DEFAULT_TMPFS_SIZE_BYTES (64ULL * 1024ULL * 1024ULL)

enum cgroup_mode {
    CGROUP_MODE_V2 = 2,
    CGROUP_MODE_V1 = 1
};

struct config {
    char cgroup_root[PATH_MAX];
    char cgroup_v1_cpu_root[PATH_MAX];
    char cgroup_v1_memory_root[PATH_MAX];
    char cgroup_v1_pids_root[PATH_MAX];
    char cgroup_v1_blkio_root[PATH_MAX];
    char group_prefix[128];
    char home_source[PATH_MAX];
    char home_target[PATH_MAX];
    char shell_path[PATH_MAX];
    uint64_t memory_max;
    uint64_t memory_swap_max;
    uint64_t tmpfs_size;
    uint64_t cpu_quota_us;
    uint64_t cpu_period_us;
    uint64_t pids_max;
    uint64_t fsize_max;
    uint64_t io_rbps;
    uint64_t io_wbps;
    uint64_t io_riops;
    uint64_t io_wiops;
    int cgroup_mode;
    int cgroup_v1_has_pids;
    int cgroup_v1_has_blkio;
    int allow_cgroup_evict;
    int enable_home_bind;
    int debug;
};

struct cgroup_paths {
    char leaf_dir[PATH_MAX];
    char cpu_dir[PATH_MAX];
    char memory_dir[PATH_MAX];
    char pids_dir[PATH_MAX];
    char blkio_dir[PATH_MAX];
};

static volatile sig_atomic_t g_child_pid = -1;

static void decode_mount_path(const char *src, char *dst, size_t dst_len);
static void join_path(char *dst, size_t dst_len, const char *left, const char *right);

static void fail(const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
    exit(EXIT_FAILURE);
}

static void fail_errno(const char *context)
{
    fprintf(stderr, "%s: %s\n", context, strerror(errno));
    exit(EXIT_FAILURE);
}

static void debug_log(const struct config *cfg, const char *fmt, ...)
{
    va_list args;

    if (!cfg->debug) {
        return;
    }

    fprintf(stderr, "[sanbox-run] ");
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
}

static uint64_t parse_u64_env(const char *name, uint64_t fallback)
{
    const char *raw = getenv(name);
    char *end = NULL;
    unsigned long long value;

    if (raw == NULL || *raw == '\0') {
        return fallback;
    }

    errno = 0;
    value = strtoull(raw, &end, 10);
    if (errno != 0 || end == raw || *end != '\0') {
        fail("invalid numeric value in %s: %s", name, raw);
    }

    return (uint64_t)value;
}

static void parse_string_env(const char *name, char *dst, size_t dst_len, const char *fallback)
{
    const char *raw = getenv(name);

    if (raw == NULL || *raw == '\0') {
        raw = fallback;
    }

    if (snprintf(dst, dst_len, "%s", raw) >= (int)dst_len) {
        fail("%s is too long", name);
    }
}

static void parse_optional_string_env(const char *name, char *dst, size_t dst_len)
{
    const char *raw = getenv(name);

    if (raw == NULL || *raw == '\0') {
        dst[0] = '\0';
        return;
    }

    if (snprintf(dst, dst_len, "%s", raw) >= (int)dst_len) {
        fail("%s is too long", name);
    }
}

static int detect_cgroup2_root(char *dst, size_t dst_len)
{
    FILE *fp;
    char line[8192];

    fp = fopen("/proc/self/mountinfo", "re");
    if (fp == NULL) {
        return -1;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char raw_mount_point[PATH_MAX];
        char *separator;

        separator = strstr(line, " - ");
        if (separator == NULL || strstr(separator, " - cgroup2 ") == NULL) {
            continue;
        }

        if (sscanf(line, "%*s %*s %*s %*s %4095s", raw_mount_point) != 1) {
            continue;
        }

        decode_mount_path(raw_mount_point, dst, dst_len);
        fclose(fp);
        return 0;
    }

    fclose(fp);
    return -1;
}

static bool option_list_contains_token(const char *text, const char *token)
{
    size_t token_len = strlen(token);
    const char *cursor = text;

    while ((cursor = strstr(cursor, token)) != NULL) {
        bool left_ok = (cursor == text) ||
                       cursor[-1] == ',' ||
                       cursor[-1] == ' ' ||
                       cursor[-1] == '\n';
        bool right_ok = cursor[token_len] == '\0' ||
                        cursor[token_len] == ',' ||
                        cursor[token_len] == ' ' ||
                        cursor[token_len] == '\n';
        if (left_ok && right_ok) {
            return true;
        }
        cursor += token_len;
    }

    return false;
}

static int detect_cgroup_v1_roots(struct config *cfg)
{
    FILE *fp;
    char line[8192];

    fp = fopen("/proc/self/mountinfo", "re");
    if (fp == NULL) {
        return -1;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char raw_mount_point[PATH_MAX];
        char mount_point[PATH_MAX];
        char *separator;

        separator = strstr(line, " - ");
        if (separator == NULL || strstr(separator, " - cgroup ") == NULL) {
            continue;
        }

        if (sscanf(line, "%*s %*s %*s %*s %4095s", raw_mount_point) != 1) {
            continue;
        }

        decode_mount_path(raw_mount_point, mount_point, sizeof(mount_point));

        if (cfg->cgroup_v1_cpu_root[0] == '\0' && option_list_contains_token(separator, "cpu")) {
            parse_string_env("SANBOX_CGROUP_V1_CPU_ROOT", cfg->cgroup_v1_cpu_root, sizeof(cfg->cgroup_v1_cpu_root), mount_point);
        }
        if (cfg->cgroup_v1_memory_root[0] == '\0' && option_list_contains_token(separator, "memory")) {
            parse_string_env("SANBOX_CGROUP_V1_MEMORY_ROOT", cfg->cgroup_v1_memory_root, sizeof(cfg->cgroup_v1_memory_root), mount_point);
        }
        if (cfg->cgroup_v1_pids_root[0] == '\0' && option_list_contains_token(separator, "pids")) {
            parse_string_env("SANBOX_CGROUP_V1_PIDS_ROOT", cfg->cgroup_v1_pids_root, sizeof(cfg->cgroup_v1_pids_root), mount_point);
            cfg->cgroup_v1_has_pids = 1;
        }
        if (cfg->cgroup_v1_blkio_root[0] == '\0' && option_list_contains_token(separator, "blkio")) {
            parse_string_env("SANBOX_CGROUP_V1_BLKIO_ROOT", cfg->cgroup_v1_blkio_root, sizeof(cfg->cgroup_v1_blkio_root), mount_point);
            cfg->cgroup_v1_has_blkio = 1;
        }
    }

    fclose(fp);

    if (cfg->cgroup_v1_cpu_root[0] == '\0' || cfg->cgroup_v1_memory_root[0] == '\0') {
        return -1;
    }

    return 0;
}

static void build_shell_command_argv(const struct config *cfg, int argc, char **argv, char ***child_argv_out)
{
    char **child_argv;
    char *shell_exec;
    const char *shell_name;
    int extra_argc = argc - 2;
    int i;

    if (cfg->shell_path[0] == '\0') {
        fail("no usable shell found");
    }
    if (access(cfg->shell_path, X_OK) != 0) {
        fail_errno(cfg->shell_path);
    }

    shell_exec = strdup(cfg->shell_path);
    if (shell_exec == NULL) {
        fail("out of memory while preparing shell executable");
    }

    shell_name = strrchr(cfg->shell_path, '/');
    if (shell_name != NULL) {
        shell_name += 1;
    } else {
        shell_name = cfg->shell_path;
    }

    if (extra_argc <= 0) {
        if (strcmp(shell_name, "bash") == 0) {
            child_argv = calloc(5, sizeof(*child_argv));
        } else {
            child_argv = calloc(3, sizeof(*child_argv));
        }
        if (child_argv == NULL) {
            fail("out of memory while preparing shell argv");
        }
        child_argv[0] = shell_exec;
        if (strcmp(shell_name, "bash") == 0) {
            child_argv[1] = "--noprofile";
            child_argv[2] = "--norc";
            child_argv[3] = "-i";
            child_argv[4] = NULL;
        } else {
            child_argv[1] = "-i";
            child_argv[2] = NULL;
        }
    } else {
        child_argv = calloc((size_t)extra_argc + 2U, sizeof(*child_argv));
        if (child_argv == NULL) {
            fail("out of memory while preparing shell argv");
        }
        child_argv[0] = shell_exec;
        for (i = 0; i < extra_argc; ++i) {
            child_argv[i + 1] = argv[i + 2];
        }
        child_argv[extra_argc + 1] = NULL;
    }

    *child_argv_out = child_argv;
}

static void load_config(struct config *cfg)
{
    memset(cfg, 0, sizeof(*cfg));

    parse_optional_string_env("SANBOX_CGROUP_ROOT", cfg->cgroup_root, sizeof(cfg->cgroup_root));
    parse_optional_string_env("SANBOX_CGROUP_V1_CPU_ROOT", cfg->cgroup_v1_cpu_root, sizeof(cfg->cgroup_v1_cpu_root));
    parse_optional_string_env("SANBOX_CGROUP_V1_MEMORY_ROOT", cfg->cgroup_v1_memory_root, sizeof(cfg->cgroup_v1_memory_root));
    parse_optional_string_env("SANBOX_CGROUP_V1_PIDS_ROOT", cfg->cgroup_v1_pids_root, sizeof(cfg->cgroup_v1_pids_root));
    parse_optional_string_env("SANBOX_CGROUP_V1_BLKIO_ROOT", cfg->cgroup_v1_blkio_root, sizeof(cfg->cgroup_v1_blkio_root));
    parse_string_env("SANBOX_GROUP_PREFIX", cfg->group_prefix, sizeof(cfg->group_prefix), DEFAULT_GROUP_PREFIX);
    parse_optional_string_env("SANBOX_HOME_SOURCE", cfg->home_source, sizeof(cfg->home_source));
    parse_optional_string_env("SANBOX_HOME_TARGET", cfg->home_target, sizeof(cfg->home_target));
    parse_optional_string_env("SANBOX_SHELL", cfg->shell_path, sizeof(cfg->shell_path));

    cfg->memory_max = parse_u64_env("SANBOX_MEM_MAX", DEFAULT_MEMORY_MAX_BYTES);
    cfg->memory_swap_max = parse_u64_env("SANBOX_SWAP_MAX", 0);
    cfg->tmpfs_size = parse_u64_env("SANBOX_TMPFS_SIZE", DEFAULT_TMPFS_SIZE_BYTES);
    cfg->cpu_quota_us = parse_u64_env("SANBOX_CPU_QUOTA_US", DEFAULT_CPU_QUOTA_US);
    cfg->cpu_period_us = parse_u64_env("SANBOX_CPU_PERIOD_US", DEFAULT_CPU_PERIOD_US);
    cfg->pids_max = parse_u64_env("SANBOX_PIDS_MAX", DEFAULT_PIDS_MAX);
    cfg->fsize_max = parse_u64_env("SANBOX_FSIZE_MAX", DEFAULT_FSIZE_MAX_BYTES);
    cfg->io_rbps = parse_u64_env("SANBOX_IO_RBPS", 0);
    cfg->io_wbps = parse_u64_env("SANBOX_IO_WBPS", 0);
    cfg->io_riops = parse_u64_env("SANBOX_IO_RIOPS", 0);
    cfg->io_wiops = parse_u64_env("SANBOX_IO_WIOPS", 0);
    cfg->allow_cgroup_evict = (int)parse_u64_env("SANBOX_ALLOW_CGROUP_EVICT", 0);
    cfg->debug = (int)parse_u64_env("SANBOX_DEBUG", 0);
    cfg->enable_home_bind = cfg->home_source[0] != '\0';
    cfg->cgroup_v1_has_pids = cfg->cgroup_v1_pids_root[0] != '\0';
    cfg->cgroup_v1_has_blkio = cfg->cgroup_v1_blkio_root[0] != '\0';

    if (cfg->cgroup_root[0] != '\0') {
        char controllers_path[PATH_MAX];

        join_path(controllers_path, sizeof(controllers_path), cfg->cgroup_root, "cgroup.controllers");
        if (access(controllers_path, R_OK) == 0) {
            cfg->cgroup_mode = CGROUP_MODE_V2;
        } else {
            fail("SANBOX_CGROUP_ROOT=%s does not look like a cgroup v2 mount point", cfg->cgroup_root);
        }
    } else if (detect_cgroup2_root(cfg->cgroup_root, sizeof(cfg->cgroup_root)) == 0) {
        cfg->cgroup_mode = CGROUP_MODE_V2;
    } else if (detect_cgroup_v1_roots(cfg) == 0) {
        cfg->cgroup_mode = CGROUP_MODE_V1;
    } else {
        fail("no usable cgroup backend found; enable cgroup v2 or provide cgroup v1 cpu/memory controller mounts");
    }

    if (cfg->enable_home_bind && cfg->home_target[0] == '\0') {
        parse_string_env("HOME", cfg->home_target, sizeof(cfg->home_target), "/root");
    }

    if (cfg->shell_path[0] == '\0') {
        const char *env_shell = getenv("SHELL");
        if (env_shell != NULL && *env_shell != '\0') {
            parse_string_env("SHELL", cfg->shell_path, sizeof(cfg->shell_path), "/bin/bash");
        }
    }

    if (cfg->shell_path[0] == '\0') {
        if (access("/bin/bash", X_OK) == 0) {
            parse_string_env("SANBOX_SHELL", cfg->shell_path, sizeof(cfg->shell_path), "/bin/bash");
        } else {
            parse_string_env("SANBOX_SHELL", cfg->shell_path, sizeof(cfg->shell_path), "/bin/sh");
        }
    }

    if (cfg->cpu_period_us == 0) {
        fail("SANBOX_CPU_PERIOD_US must be greater than 0");
    }
}

static void join_path(char *dst, size_t dst_len, const char *left, const char *right)
{
    if (snprintf(dst, dst_len, "%s/%s", left, right) >= (int)dst_len) {
        fail("path is too long");
    }
}

static void write_text_file(const char *path, const char *content)
{
    int fd;
    ssize_t total = 0;
    size_t len = strlen(content);

    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        fail_errno(path);
    }

    while ((size_t)total < len) {
        ssize_t written = write(fd, content + total, len - (size_t)total);
        if (written < 0) {
            close(fd);
            fail_errno(path);
        }
        total += written;
    }

    close(fd);
}

static int try_write_text_file(const char *path, const char *content)
{
    int fd;
    ssize_t total = 0;
    size_t len = strlen(content);

    fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    while ((size_t)total < len) {
        ssize_t written = write(fd, content + total, len - (size_t)total);
        if (written < 0) {
            int saved_errno = errno;
            close(fd);
            errno = saved_errno;
            return -1;
        }
        total += written;
    }

    close(fd);
    return 0;
}

static int read_text_file(const char *path, char *buf, size_t buf_len)
{
    int fd;
    ssize_t nread;

    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }

    nread = read(fd, buf, buf_len - 1);
    close(fd);
    if (nread < 0) {
        return -1;
    }

    buf[nread] = '\0';
    return 0;
}

static bool path_equals_or_is_child(const char *path, const char *prefix)
{
    size_t prefix_len = strlen(prefix);

    if (strncmp(path, prefix, prefix_len) != 0) {
        return false;
    }

    return path[prefix_len] == '\0' || path[prefix_len] == '/';
}

static void decode_mount_path(const char *src, char *dst, size_t dst_len)
{
    size_t src_i = 0;
    size_t dst_i = 0;

    while (src[src_i] != '\0') {
        if (src[src_i] == '\\' &&
            isdigit((unsigned char)src[src_i + 1]) &&
            isdigit((unsigned char)src[src_i + 2]) &&
            isdigit((unsigned char)src[src_i + 3])) {
            int value = (src[src_i + 1] - '0') * 64 +
                        (src[src_i + 2] - '0') * 8 +
                        (src[src_i + 3] - '0');
            if (dst_i + 1 >= dst_len) {
                fail("decoded mount path is too long");
            }
            dst[dst_i++] = (char)value;
            src_i += 4;
            continue;
        }

        if (dst_i + 1 >= dst_len) {
            fail("decoded mount path is too long");
        }
        dst[dst_i++] = src[src_i++];
    }

    dst[dst_i] = '\0';
}

struct mount_entry {
    char path[PATH_MAX];
};

static int compare_mount_entries_desc(const void *left, const void *right)
{
    const struct mount_entry *a = (const struct mount_entry *)left;
    const struct mount_entry *b = (const struct mount_entry *)right;
    size_t a_len = strlen(a->path);
    size_t b_len = strlen(b->path);

    if (a_len < b_len) {
        return 1;
    }
    if (a_len > b_len) {
        return -1;
    }
    return strcmp(b->path, a->path);
}

static bool should_keep_mount_writable(const char *path)
{
    return path_equals_or_is_child(path, "/proc") ||
           path_equals_or_is_child(path, "/sys") ||
           path_equals_or_is_child(path, "/dev") ||
           path_equals_or_is_child(path, "/tmp") ||
           path_equals_or_is_child(path, "/var/tmp");
}

static bool should_keep_mount_writable_with_config(const struct config *cfg, const char *path)
{
    if (should_keep_mount_writable(path)) {
        return true;
    }

    if (cfg->enable_home_bind &&
        (path_equals_or_is_child(path, cfg->home_source) || path_equals_or_is_child(path, cfg->home_target))) {
        return true;
    }

    return false;
}

static void mkdir_p_if_missing(const char *path, mode_t mode)
{
    char tmp[PATH_MAX];
    size_t len;
    size_t i;

    if (path == NULL || *path == '\0') {
        return;
    }

    if (snprintf(tmp, sizeof(tmp), "%s", path) >= (int)sizeof(tmp)) {
        fail("path is too long");
    }

    len = strlen(tmp);
    if (len == 0) {
        return;
    }

    if (len > 1 && tmp[len - 1] == '/') {
        tmp[len - 1] = '\0';
    }

    for (i = 1; tmp[i] != '\0'; ++i) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
                fail_errno(tmp);
            }
            tmp[i] = '/';
        }
    }

    if (mkdir(tmp, mode) != 0 && errno != EEXIST) {
        fail_errno(tmp);
    }
}

static void bind_home_directory(const struct config *cfg)
{
    struct stat st;

    if (!cfg->enable_home_bind) {
        return;
    }

    if (stat(cfg->home_source, &st) != 0) {
        fail_errno(cfg->home_source);
    }
    if (!S_ISDIR(st.st_mode)) {
        fail("SANBOX_HOME_SOURCE must be a directory: %s", cfg->home_source);
    }

    mkdir_p_if_missing(cfg->home_target, 0755);
    if (mount(cfg->home_source, cfg->home_target, NULL, MS_BIND | MS_REC, NULL) != 0) {
        fail_errno(cfg->home_target);
    }

    if (setenv("HOME", cfg->home_target, 1) != 0) {
        fail_errno("setenv(HOME)");
    }
}

static void mount_private_tmpfs(const struct config *cfg, const char *target)
{
    char options[128];

    if (access(target, F_OK) != 0) {
        return;
    }

    snprintf(options, sizeof(options), "mode=1777,size=%" PRIu64, cfg->tmpfs_size);
    if (mount("tmpfs", target, "tmpfs", 0, options) != 0) {
        fail_errno(target);
    }
}

static void make_mount_readonly(const char *path)
{
    if (mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
        fail_errno(path);
    }
}

static void debug_log_root_mount_lines(const struct config *cfg, const char *label, const char *proc_file)
{
    FILE *fp;
    char line[8192];

    if (!cfg->debug) {
        return;
    }

    fp = fopen(proc_file, "re");
    if (fp == NULL) {
        debug_log(cfg, "[mount-debug] %s: failed to open %s: %s", label, proc_file, strerror(errno));
        return;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char mount_point[PATH_MAX];
        char raw_mount_point[PATH_MAX];

        mount_point[0] = '\0';
        raw_mount_point[0] = '\0';

        if (strcmp(proc_file, "/proc/self/mountinfo") == 0) {
            if (sscanf(line, "%*s %*s %*s %*s %4095s", raw_mount_point) != 1) {
                continue;
            }
            decode_mount_path(raw_mount_point, mount_point, sizeof(mount_point));
            if (strcmp(mount_point, "/") != 0) {
                continue;
            }
        } else {
            if (sscanf(line, "%*s %4095s", raw_mount_point) != 1) {
                continue;
            }
            if (strcmp(raw_mount_point, "/") != 0) {
                continue;
            }
        }

        line[strcspn(line, "\n")] = '\0';
        debug_log(cfg, "[mount-debug] %s %s => %s", label, proc_file, line);
    }

    fclose(fp);
}

static void describe_mount_point(const char *target_path,
                                 char *mount_options,
                                 size_t mount_options_len,
                                 char *fs_type,
                                 size_t fs_type_len,
                                 char *source,
                                 size_t source_len)
{
    FILE *fp;
    char line[8192];

    mount_options[0] = '\0';
    fs_type[0] = '\0';
    source[0] = '\0';

    fp = fopen("/proc/self/mountinfo", "re");
    if (fp == NULL) {
        snprintf(mount_options, mount_options_len, "unknown");
        snprintf(fs_type, fs_type_len, "unknown");
        snprintf(source, source_len, "unknown");
        return;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char raw_mount_point[PATH_MAX];
        char mount_point[PATH_MAX];
        char raw_options[256];
        char raw_fs_type[128];
        char raw_source[PATH_MAX];
        char *separator;

        if (sscanf(line, "%*s %*s %*s %*s %4095s %255s", raw_mount_point, raw_options) != 2) {
            continue;
        }

        decode_mount_path(raw_mount_point, mount_point, sizeof(mount_point));
        if (strcmp(mount_point, target_path) != 0) {
            continue;
        }

        separator = strstr(line, " - ");
        if (separator != NULL &&
            sscanf(separator, " - %127s %4095s", raw_fs_type, raw_source) >= 1) {
            snprintf(fs_type, fs_type_len, "%s", raw_fs_type);
            if (raw_source[0] != '\0') {
                snprintf(source, source_len, "%s", raw_source);
            }
        }

        snprintf(mount_options, mount_options_len, "%s", raw_options);
    }

    fclose(fp);
    if (mount_options[0] == '\0') {
        snprintf(mount_options, mount_options_len, "unknown");
        snprintf(fs_type, fs_type_len, "unknown");
        snprintf(source, source_len, "unknown");
    }
}

static void configure_shell_environment(const struct config *cfg)
{
    char prompt[256];

    snprintf(prompt, sizeof(prompt), "\\u@sandbox-shell:\\w\\$ ");

    if (setenv("SANBOX_RUN_ACTIVE", "1", 1) != 0) {
        fail_errno("setenv(SANBOX_RUN_ACTIVE)");
    }
    if (setenv("SANBOX_CGROUP_BACKEND", cfg->cgroup_mode == CGROUP_MODE_V2 ? "v2" : "v1", 1) != 0) {
        fail_errno("setenv(SANBOX_CGROUP_BACKEND)");
    }
    if (setenv("HOSTNAME", "sandbox-shell", 1) != 0) {
        fail_errno("setenv(HOSTNAME)");
    }
    if (setenv("CONDA_CHANGEPS1", "no", 1) != 0) {
        fail_errno("setenv(CONDA_CHANGEPS1)");
    }
    if (setenv("CONDA_PROMPT_MODIFIER", "", 1) != 0) {
        fail_errno("setenv(CONDA_PROMPT_MODIFIER)");
    }
    if (setenv("VIRTUAL_ENV_DISABLE_PROMPT", "1", 1) != 0) {
        fail_errno("setenv(VIRTUAL_ENV_DISABLE_PROMPT)");
    }
    if (setenv("PROMPT_COMMAND", "", 1) != 0) {
        fail_errno("setenv(PROMPT_COMMAND)");
    }
    if (setenv("PS1", prompt, 1) != 0) {
        fail_errno("setenv(PS1)");
    }
}

static void build_home_description(const struct config *cfg, char *home_description, size_t home_description_len)
{
    if (cfg->enable_home_bind) {
        snprintf(home_description, home_description_len, "%s -> %s", cfg->home_target, cfg->home_source);
    } else {
        const char *home_env = getenv("HOME");
        snprintf(home_description, home_description_len, "%s", home_env != NULL ? home_env : "(default)");
    }
}

static void print_json_escaped(FILE *out, const char *value)
{
    const unsigned char *cursor = (const unsigned char *)value;

    fputc('"', out);
    while (*cursor != '\0') {
        switch (*cursor) {
            case '\\':
                fputs("\\\\", out);
                break;
            case '"':
                fputs("\\\"", out);
                break;
            case '\b':
                fputs("\\b", out);
                break;
            case '\f':
                fputs("\\f", out);
                break;
            case '\n':
                fputs("\\n", out);
                break;
            case '\r':
                fputs("\\r", out);
                break;
            case '\t':
                fputs("\\t", out);
                break;
            default:
                if (*cursor < 0x20) {
                    fprintf(out, "\\u%04x", *cursor);
                } else {
                    fputc(*cursor, out);
                }
                break;
        }
        ++cursor;
    }
    fputc('"', out);
}

static void print_shell_banner(const struct config *cfg)
{
    char root_mount_options[256];
    char root_fs_type[128];
    char root_source[PATH_MAX];
    char home_description[(PATH_MAX * 2) + 32];

    describe_mount_point("/", root_mount_options, sizeof(root_mount_options),
                         root_fs_type, sizeof(root_fs_type),
                         root_source, sizeof(root_source));
    build_home_description(cfg, home_description, sizeof(home_description));

    fprintf(stderr,
            "\n=== sanbox-run shell ===\n"
            "backend: %s\n"
            "root.mount: %s\n"
            "root.fs: %s\n"
            "root.source: %s\n"
            "home.map: %s\n"
            "shell: %s\n"
            "========================\n\n",
            cfg->cgroup_mode == CGROUP_MODE_V2 ? "cgroup v2" : "cgroup v1",
            root_mount_options,
            root_fs_type,
            root_source,
            home_description,
            cfg->shell_path);
}

static void print_inspect_report(const struct config *cfg, const struct cgroup_paths *paths, const char *exec_path)
{
    char root_mount_options[256];
    char root_fs_type[128];
    char root_source[PATH_MAX];
    char home_description[(PATH_MAX * 2) + 32];

    describe_mount_point("/", root_mount_options, sizeof(root_mount_options),
                         root_fs_type, sizeof(root_fs_type),
                         root_source, sizeof(root_source));
    build_home_description(cfg, home_description, sizeof(home_description));

    printf("=== sanbox-run inspect ===\n");
    printf("cgroup.backend=%s\n", cfg->cgroup_mode == CGROUP_MODE_V2 ? "v2" : "v1");
    printf("cgroup.leaf=%s\n", paths->leaf_dir);
    printf("exec.target=%s\n", exec_path != NULL ? exec_path : "(inspect)");
    printf("root.mount=%s\n", root_mount_options);
    printf("root.fs=%s\n", root_fs_type);
    printf("root.source=%s\n", root_source);
    printf("home.map=%s\n", home_description);
    printf("memory.max=%" PRIu64 "\n", cfg->memory_max);
    printf("memory.swap.max=%" PRIu64 "\n", cfg->memory_swap_max);
    printf("cpu.quota_us=%" PRIu64 "\n", cfg->cpu_quota_us);
    printf("cpu.period_us=%" PRIu64 "\n", cfg->cpu_period_us);
    printf("pids.max=%" PRIu64 "\n", cfg->pids_max);
    printf("fsize.max=%" PRIu64 "\n", cfg->fsize_max);
    printf("shell=%s\n", cfg->shell_path);
    printf("==========================\n");
    fflush(stdout);
}

static void print_json_inspect_report(const struct config *cfg, const struct cgroup_paths *paths, const char *exec_path)
{
    char root_mount_options[256];
    char root_fs_type[128];
    char root_source[PATH_MAX];
    char home_description[(PATH_MAX * 2) + 32];

    describe_mount_point("/", root_mount_options, sizeof(root_mount_options),
                         root_fs_type, sizeof(root_fs_type),
                         root_source, sizeof(root_source));
    build_home_description(cfg, home_description, sizeof(home_description));

    fputs("{\n", stdout);
    fputs("  \"cgroup\": {\n", stdout);
    fputs("    \"backend\": ", stdout);
    print_json_escaped(stdout, cfg->cgroup_mode == CGROUP_MODE_V2 ? "v2" : "v1");
    fputs(",\n    \"leaf\": ", stdout);
    print_json_escaped(stdout, paths->leaf_dir);
    fputs("\n  },\n", stdout);
    fputs("  \"exec\": {\n    \"target\": ", stdout);
    print_json_escaped(stdout, exec_path != NULL ? exec_path : "(inspect)");
    fputs("\n  },\n", stdout);
    fputs("  \"root\": {\n    \"mount\": ", stdout);
    print_json_escaped(stdout, root_mount_options);
    fputs(",\n    \"fs\": ", stdout);
    print_json_escaped(stdout, root_fs_type);
    fputs(",\n    \"source\": ", stdout);
    print_json_escaped(stdout, root_source);
    fputs("\n  },\n", stdout);
    fputs("  \"home\": {\n    \"map\": ", stdout);
    print_json_escaped(stdout, home_description);
    fputs("\n  },\n", stdout);
    fputs("  \"limits\": {\n", stdout);
    fprintf(stdout,
            "    \"memory_max\": %" PRIu64 ",\n"
            "    \"memory_swap_max\": %" PRIu64 ",\n"
            "    \"cpu_quota_us\": %" PRIu64 ",\n"
            "    \"cpu_period_us\": %" PRIu64 ",\n"
            "    \"pids_max\": %" PRIu64 ",\n"
            "    \"fsize_max\": %" PRIu64 ",\n"
            "    \"tmpfs_size\": %" PRIu64 "\n",
            cfg->memory_max,
            cfg->memory_swap_max,
            cfg->cpu_quota_us,
            cfg->cpu_period_us,
            cfg->pids_max,
            cfg->fsize_max,
            cfg->tmpfs_size);
    fputs("  },\n", stdout);
    fputs("  \"shell\": {\n    \"path\": ", stdout);
    print_json_escaped(stdout, cfg->shell_path);
    fputs("\n  }\n", stdout);
    fputs("}\n", stdout);
    fflush(stdout);
}

static void remount_host_root_readonly(const struct config *cfg)
{
    FILE *fp;
    char line[8192];
    struct mount_entry *entries = NULL;
    size_t count = 0;
    size_t capacity = 0;
    size_t i;

    if (unshare(CLONE_NEWNS) != 0) {
        fail_errno("unshare(CLONE_NEWNS)");
    }

    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        fail_errno("mount(/ private)");
    }

    debug_log_root_mount_lines(cfg, "after-private", "/proc/self/mountinfo");
    debug_log_root_mount_lines(cfg, "after-private", "/proc/mounts");

    mount_private_tmpfs(cfg, "/tmp");
    mount_private_tmpfs(cfg, "/var/tmp");
    bind_home_directory(cfg);

    fp = fopen("/proc/self/mountinfo", "re");
    if (fp == NULL) {
        fail_errno("fopen(/proc/self/mountinfo)");
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        char raw_path[PATH_MAX];
        struct mount_entry entry;

        if (sscanf(line, "%*s %*s %*s %*s %4095s", raw_path) != 1) {
            continue;
        }

        decode_mount_path(raw_path, entry.path, sizeof(entry.path));
        if (should_keep_mount_writable_with_config(cfg, entry.path)) {
            continue;
        }

        if (count == capacity) {
            size_t new_capacity = capacity == 0 ? 32 : capacity * 2;
            struct mount_entry *new_entries = realloc(entries, new_capacity * sizeof(*entries));
            if (new_entries == NULL) {
                fclose(fp);
                free(entries);
                fail("out of memory while reading mountinfo");
            }
            entries = new_entries;
            capacity = new_capacity;
        }

        entries[count++] = entry;
    }

    fclose(fp);
    qsort(entries, count, sizeof(*entries), compare_mount_entries_desc);

    for (i = 0; i < count; ++i) {
        if (entries[i].path[0] == '\0') {
            continue;
        }
        if (strcmp(entries[i].path, "/") == 0) {
            debug_log_root_mount_lines(cfg, "before-root-readonly", "/proc/self/mountinfo");
            debug_log_root_mount_lines(cfg, "before-root-readonly", "/proc/mounts");
            make_mount_readonly(entries[i].path);
            debug_log_root_mount_lines(cfg, "after-root-readonly", "/proc/self/mountinfo");
            debug_log_root_mount_lines(cfg, "after-root-readonly", "/proc/mounts");
            continue;
        }
        if (mount(entries[i].path, entries[i].path, NULL, MS_BIND, NULL) != 0) {
            char failed_path[PATH_MAX];

            snprintf(failed_path, sizeof(failed_path), "%s", entries[i].path);
            free(entries);
            fail_errno(failed_path);
        }
        if (mount(NULL, entries[i].path, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL) != 0) {
            char failed_path[PATH_MAX];

            snprintf(failed_path, sizeof(failed_path), "%s", entries[i].path);
            free(entries);
            fail_errno(failed_path);
        }
    }

    debug_log_root_mount_lines(cfg, "after-remount-loop", "/proc/self/mountinfo");
    debug_log_root_mount_lines(cfg, "after-remount-loop", "/proc/mounts");

    free(entries);
}

static void mkdir_if_missing(const char *path)
{
    if (mkdir(path, 0755) == 0) {
        return;
    }

    if (errno == EEXIST) {
        return;
    }

    fail_errno(path);
}

static bool controller_available(const char *controllers, const char *name)
{
    size_t name_len = strlen(name);
    const char *cursor = controllers;

    while ((cursor = strstr(cursor, name)) != NULL) {
        bool left_ok = (cursor == controllers) || (*(cursor - 1) == ' ') || (*(cursor - 1) == '\n');
        bool right_ok = cursor[name_len] == '\0' || cursor[name_len] == ' ' || cursor[name_len] == '\n';
        if (left_ok && right_ok) {
            return true;
        }
        cursor += name_len;
    }

    return false;
}

static void evacuate_cgroup_processes(const struct config *cfg, const char *cgroup_dir)
{
    char procs_path[PATH_MAX];
    char hold_dir[PATH_MAX];
    char hold_procs_path[PATH_MAX];
    char pids_buf[4096];
    char *saveptr = NULL;
    char *pid_text;

    join_path(procs_path, sizeof(procs_path), cgroup_dir, "cgroup.procs");
    if (snprintf(hold_dir, sizeof(hold_dir), "%s/%s-runtime", cgroup_dir, cfg->group_prefix) >= (int)sizeof(hold_dir)) {
        fail("cgroup hold path is too long");
    }

    mkdir_if_missing(hold_dir);
    join_path(hold_procs_path, sizeof(hold_procs_path), hold_dir, "cgroup.procs");

    if (read_text_file(procs_path, pids_buf, sizeof(pids_buf)) != 0) {
        fail_errno(procs_path);
    }

    pid_text = strtok_r(pids_buf, "\n", &saveptr);
    while (pid_text != NULL) {
        if (*pid_text != '\0') {
            write_text_file(hold_procs_path, pid_text);
        }
        pid_text = strtok_r(NULL, "\n", &saveptr);
    }
}

static void enable_controllers_at_path(const struct config *cfg, const char *cgroup_dir)
{
    char controllers_path[PATH_MAX];
    char subtree_path[PATH_MAX];
    char controllers[512];
    char enable_line[256];
    int offset = 0;

    join_path(controllers_path, sizeof(controllers_path), cgroup_dir, "cgroup.controllers");
    join_path(subtree_path, sizeof(subtree_path), cgroup_dir, "cgroup.subtree_control");

    if (read_text_file(controllers_path, controllers, sizeof(controllers)) != 0) {
        fail("failed to read %s; ensure cgroup v2 is mounted", controllers_path);
    }

    if (controller_available(controllers, "cpu")) {
        offset += snprintf(enable_line + offset, sizeof(enable_line) - (size_t)offset, "+cpu ");
    }
    if (controller_available(controllers, "memory")) {
        offset += snprintf(enable_line + offset, sizeof(enable_line) - (size_t)offset, "+memory ");
    }
    if (controller_available(controllers, "pids")) {
        offset += snprintf(enable_line + offset, sizeof(enable_line) - (size_t)offset, "+pids ");
    }
    if (controller_available(controllers, "io")) {
        offset += snprintf(enable_line + offset, sizeof(enable_line) - (size_t)offset, "+io ");
    }

    if (offset == 0) {
        fail("required cgroup controllers are unavailable under %s", cgroup_dir);
    }

    if (enable_line[offset - 1] == ' ') {
        enable_line[offset - 1] = '\0';
    }

    if (access(subtree_path, W_OK) != 0) {
        fail("cgroup subtree control is not writable: %s", subtree_path);
    }

    if (try_write_text_file(subtree_path, enable_line) == 0) {
        return;
    }

    if (errno == EBUSY && cfg->allow_cgroup_evict) {
        debug_log(cfg, "cgroup %s is populated; evacuating processes before enabling controllers", cgroup_dir);
        evacuate_cgroup_processes(cfg, cgroup_dir);
        if (try_write_text_file(subtree_path, enable_line) == 0) {
            return;
        }
    }

    fail_errno(subtree_path);
}

static void apply_rlimits(const struct config *cfg)
{
    struct rlimit fsize_limit;

    fsize_limit.rlim_cur = (rlim_t)cfg->fsize_max;
    fsize_limit.rlim_max = (rlim_t)cfg->fsize_max;

    if (setrlimit(RLIMIT_FSIZE, &fsize_limit) != 0) {
        fail_errno("setrlimit(RLIMIT_FSIZE)");
    }
}

static void apply_cgroup_limits_v2(const struct config *cfg, const char *leaf_dir, const char *exec_path)
{
    char path[PATH_MAX];
    char value[256];
    struct stat st;
    int len;

    join_path(path, sizeof(path), leaf_dir, "memory.max");
    snprintf(value, sizeof(value), "%" PRIu64, cfg->memory_max);
    write_text_file(path, value);

    join_path(path, sizeof(path), leaf_dir, "memory.swap.max");
    if (access(path, W_OK) == 0) {
        snprintf(value, sizeof(value), "%" PRIu64, cfg->memory_swap_max);
        write_text_file(path, value);
    }

    join_path(path, sizeof(path), leaf_dir, "memory.oom.group");
    if (access(path, W_OK) == 0) {
        write_text_file(path, "1");
    }

    join_path(path, sizeof(path), leaf_dir, "cpu.max");
    snprintf(value, sizeof(value), "%" PRIu64 " %" PRIu64, cfg->cpu_quota_us, cfg->cpu_period_us);
    write_text_file(path, value);

    join_path(path, sizeof(path), leaf_dir, "pids.max");
    snprintf(value, sizeof(value), "%" PRIu64, cfg->pids_max);
    write_text_file(path, value);

    if (cfg->io_rbps == 0 && cfg->io_wbps == 0 && cfg->io_riops == 0 && cfg->io_wiops == 0) {
        return;
    }

    join_path(path, sizeof(path), leaf_dir, "io.max");
    if (access(path, W_OK) != 0) {
        fail("io controller is unavailable; cannot write %s", path);
    }

    if (stat(exec_path, &st) != 0) {
        fail_errno("stat(exec_path)");
    }

    len = snprintf(value, sizeof(value), "%u:%u", major(st.st_dev), minor(st.st_dev));
    if (cfg->io_rbps > 0) {
        len += snprintf(value + len, sizeof(value) - (size_t)len, " rbps=%" PRIu64, cfg->io_rbps);
    }
    if (cfg->io_wbps > 0) {
        len += snprintf(value + len, sizeof(value) - (size_t)len, " wbps=%" PRIu64, cfg->io_wbps);
    }
    if (cfg->io_riops > 0) {
        len += snprintf(value + len, sizeof(value) - (size_t)len, " riops=%" PRIu64, cfg->io_riops);
    }
    if (cfg->io_wiops > 0) {
        len += snprintf(value + len, sizeof(value) - (size_t)len, " wiops=%" PRIu64, cfg->io_wiops);
    }

    write_text_file(path, value);
}

static void create_leaf_cgroup_v2(const struct config *cfg, char *leaf_dir, size_t leaf_dir_len)
{
    char parent_dir[PATH_MAX];
    struct timespec ts;
    long long ts_ns;

    enable_controllers_at_path(cfg, cfg->cgroup_root);

    join_path(parent_dir, sizeof(parent_dir), cfg->cgroup_root, cfg->group_prefix);
    mkdir_if_missing(parent_dir);
    enable_controllers_at_path(cfg, parent_dir);

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        fail_errno("clock_gettime");
    }

    ts_ns = (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    if (snprintf(leaf_dir, leaf_dir_len, "%s/%lld-%d", parent_dir, ts_ns, (int)getpid()) >= (int)leaf_dir_len) {
        fail("leaf cgroup path is too long");
    }

    mkdir_if_missing(leaf_dir);
}

static void cleanup_cgroup_v2(const char *leaf_dir)
{
    char kill_path[PATH_MAX];
    char events_path[PATH_MAX];
    char events_buf[256];
    int i;

    if (rmdir(leaf_dir) == 0 || errno == ENOENT) {
        return;
    }

    if (errno != EBUSY) {
        fprintf(stderr, "warning: failed to remove cgroup %s: %s\n", leaf_dir, strerror(errno));
        return;
    }

    join_path(kill_path, sizeof(kill_path), leaf_dir, "cgroup.kill");
    if (access(kill_path, W_OK) == 0) {
        write_text_file(kill_path, "1");
    }

    join_path(events_path, sizeof(events_path), leaf_dir, "cgroup.events");
    for (i = 0; i < 50; ++i) {
        if (read_text_file(events_path, events_buf, sizeof(events_buf)) == 0 &&
            strstr(events_buf, "populated 0") != NULL) {
            break;
        }
        usleep(10000);
    }

    if (rmdir(leaf_dir) != 0 && errno != ENOENT) {
        fprintf(stderr, "warning: failed to remove cgroup %s: %s\n", leaf_dir, strerror(errno));
    }
}

static void forward_signal(int signo)
{
    pid_t child = (pid_t)g_child_pid;

    if (child > 0) {
        kill(child, signo);
    }
}

static void install_signal_forwarders(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal;
    sigemptyset(&sa.sa_mask);

    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGQUIT, &sa, NULL);
}

static void move_pid_to_cgroup_v2(const char *leaf_dir, pid_t pid)
{
    char procs_path[PATH_MAX];
    char value[64];

    join_path(procs_path, sizeof(procs_path), leaf_dir, "cgroup.procs");
    snprintf(value, sizeof(value), "%d", (int)pid);
    write_text_file(procs_path, value);
}

static uint64_t checked_add_u64(uint64_t left, uint64_t right, const char *context)
{
    if (UINT64_MAX - left < right) {
        fail("value overflow while computing %s", context);
    }

    return left + right;
}

static void create_leaf_name(char *leaf_name, size_t leaf_name_len)
{
    struct timespec ts;
    long long ts_ns;

    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        fail_errno("clock_gettime");
    }

    ts_ns = (long long)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    if (snprintf(leaf_name, leaf_name_len, "%lld-%d", ts_ns, (int)getpid()) >= (int)leaf_name_len) {
        fail("leaf cgroup name is too long");
    }
}

static void create_cgroup_dir_v1(const char *controller_root,
                                 const char *group_prefix,
                                 const char *leaf_name,
                                 char *dst,
                                 size_t dst_len)
{
    char parent_dir[PATH_MAX];

    join_path(parent_dir, sizeof(parent_dir), controller_root, group_prefix);
    mkdir_if_missing(parent_dir);

    if (snprintf(dst, dst_len, "%s/%s", parent_dir, leaf_name) >= (int)dst_len) {
        fail("v1 cgroup path is too long");
    }

    mkdir_if_missing(dst);
}

static void write_pid_to_tasks_file(const char *cgroup_dir, pid_t pid)
{
    char tasks_path[PATH_MAX];
    char value[64];

    if (cgroup_dir[0] == '\0') {
        return;
    }

    join_path(tasks_path, sizeof(tasks_path), cgroup_dir, "tasks");
    snprintf(value, sizeof(value), "%d", (int)pid);
    write_text_file(tasks_path, value);
}

static void write_u64_file_in_dir(const char *dir_path, const char *file_name, uint64_t value)
{
    char path[PATH_MAX];
    char text[64];

    join_path(path, sizeof(path), dir_path, file_name);
    snprintf(text, sizeof(text), "%" PRIu64, value);
    write_text_file(path, text);
}

static void write_v1_io_limit_file(const char *dir_path,
                                   const char *file_name,
                                   unsigned int major_num,
                                   unsigned int minor_num,
                                   uint64_t value)
{
    char path[PATH_MAX];
    char text[128];

    join_path(path, sizeof(path), dir_path, file_name);
    snprintf(text, sizeof(text), "%u:%u %" PRIu64, major_num, minor_num, value);
    write_text_file(path, text);
}

static void create_leaf_cgroup_v1(const struct config *cfg, struct cgroup_paths *paths)
{
    char leaf_name[128];

    create_leaf_name(leaf_name, sizeof(leaf_name));

    create_cgroup_dir_v1(cfg->cgroup_v1_cpu_root, cfg->group_prefix, leaf_name, paths->cpu_dir, sizeof(paths->cpu_dir));
    create_cgroup_dir_v1(cfg->cgroup_v1_memory_root, cfg->group_prefix, leaf_name, paths->memory_dir, sizeof(paths->memory_dir));
    snprintf(paths->leaf_dir, sizeof(paths->leaf_dir), "%s", paths->memory_dir);

    if (cfg->cgroup_v1_has_pids) {
        create_cgroup_dir_v1(cfg->cgroup_v1_pids_root, cfg->group_prefix, leaf_name, paths->pids_dir, sizeof(paths->pids_dir));
    }
    if (cfg->cgroup_v1_has_blkio) {
        create_cgroup_dir_v1(cfg->cgroup_v1_blkio_root, cfg->group_prefix, leaf_name, paths->blkio_dir, sizeof(paths->blkio_dir));
    }
}

static void apply_cgroup_limits_v1(const struct config *cfg, const struct cgroup_paths *paths, const char *exec_path)
{
    char path[PATH_MAX];
    struct stat st;

    write_u64_file_in_dir(paths->memory_dir, "memory.limit_in_bytes", cfg->memory_max);

    join_path(path, sizeof(path), paths->memory_dir, "memory.memsw.limit_in_bytes");
    if (access(path, W_OK) == 0) {
        write_u64_file_in_dir(paths->memory_dir,
                              "memory.memsw.limit_in_bytes",
                              checked_add_u64(cfg->memory_max, cfg->memory_swap_max, "memory.memsw.limit_in_bytes"));
    }

    write_u64_file_in_dir(paths->cpu_dir, "cpu.cfs_quota_us", cfg->cpu_quota_us);
    write_u64_file_in_dir(paths->cpu_dir, "cpu.cfs_period_us", cfg->cpu_period_us);

    if (cfg->cgroup_v1_has_pids) {
        write_u64_file_in_dir(paths->pids_dir, "pids.max", cfg->pids_max);
    }

    if (cfg->io_rbps == 0 && cfg->io_wbps == 0 && cfg->io_riops == 0 && cfg->io_wiops == 0) {
        return;
    }
    if (!cfg->cgroup_v1_has_blkio) {
        fail("blkio controller is unavailable; cannot apply SANBOX_IO_* limits under cgroup v1");
    }

    if (stat(exec_path, &st) != 0) {
        fail_errno("stat(exec_path)");
    }

    if (cfg->io_rbps > 0) {
        write_v1_io_limit_file(paths->blkio_dir, "blkio.throttle.read_bps_device", major(st.st_dev), minor(st.st_dev), cfg->io_rbps);
    }
    if (cfg->io_wbps > 0) {
        write_v1_io_limit_file(paths->blkio_dir, "blkio.throttle.write_bps_device", major(st.st_dev), minor(st.st_dev), cfg->io_wbps);
    }
    if (cfg->io_riops > 0) {
        write_v1_io_limit_file(paths->blkio_dir, "blkio.throttle.read_iops_device", major(st.st_dev), minor(st.st_dev), cfg->io_riops);
    }
    if (cfg->io_wiops > 0) {
        write_v1_io_limit_file(paths->blkio_dir, "blkio.throttle.write_iops_device", major(st.st_dev), minor(st.st_dev), cfg->io_wiops);
    }
}

static void cleanup_cgroup_v1_dir(const char *dir_path)
{
    if (dir_path[0] == '\0') {
        return;
    }

    if (rmdir(dir_path) != 0 && errno != ENOENT) {
        fprintf(stderr, "warning: failed to remove cgroup %s: %s\n", dir_path, strerror(errno));
    }
}

static void cleanup_cgroup_v1(const struct cgroup_paths *paths)
{
    cleanup_cgroup_v1_dir(paths->blkio_dir);
    cleanup_cgroup_v1_dir(paths->pids_dir);
    cleanup_cgroup_v1_dir(paths->cpu_dir);
    cleanup_cgroup_v1_dir(paths->memory_dir);
}

static void move_pid_to_cgroup_v1(const struct config *cfg, const struct cgroup_paths *paths, pid_t pid)
{
    write_pid_to_tasks_file(paths->cpu_dir, pid);
    write_pid_to_tasks_file(paths->memory_dir, pid);

    if (cfg->cgroup_v1_has_pids) {
        write_pid_to_tasks_file(paths->pids_dir, pid);
    }
    if (cfg->cgroup_v1_has_blkio) {
        write_pid_to_tasks_file(paths->blkio_dir, pid);
    }
}

static void create_leaf_cgroup(const struct config *cfg, struct cgroup_paths *paths)
{
    memset(paths, 0, sizeof(*paths));

    if (cfg->cgroup_mode == CGROUP_MODE_V2) {
        create_leaf_cgroup_v2(cfg, paths->leaf_dir, sizeof(paths->leaf_dir));
        return;
    }

    create_leaf_cgroup_v1(cfg, paths);
}

static void apply_cgroup_limits(const struct config *cfg, const struct cgroup_paths *paths, const char *exec_path)
{
    if (cfg->cgroup_mode == CGROUP_MODE_V2) {
        apply_cgroup_limits_v2(cfg, paths->leaf_dir, exec_path);
        return;
    }

    apply_cgroup_limits_v1(cfg, paths, exec_path);
}

static void move_pid_to_cgroup(const struct config *cfg, const struct cgroup_paths *paths, pid_t pid)
{
    if (cfg->cgroup_mode == CGROUP_MODE_V2) {
        move_pid_to_cgroup_v2(paths->leaf_dir, pid);
        return;
    }

    move_pid_to_cgroup_v1(cfg, paths, pid);
}

static void cleanup_cgroup(const struct config *cfg, const struct cgroup_paths *paths)
{
    if (cfg->cgroup_mode == CGROUP_MODE_V2) {
        cleanup_cgroup_v2(paths->leaf_dir);
        return;
    }

    cleanup_cgroup_v1(paths);
}

static int wait_for_child(pid_t child_pid)
{
    int status;

    while (waitpid(child_pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        fail_errno("waitpid");
    }

    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }

    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }

    return EXIT_FAILURE;
}

int main(int argc, char **argv)
{
    struct config cfg;
    struct cgroup_paths cgroup_paths;
    char **child_argv = NULL;
    const char *exec_path;
    int inspect_mode = 0;
    int json_inspect_mode = 0;
    int shell_mode = 0;
    int sync_pipe[2];
    pid_t child_pid;
    char sync_buf;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <executable> [args...]\n", argv[0]);
        fprintf(stderr, "   or: %s --shell [shell-args...]\n", argv[0]);
        fprintf(stderr, "   or: %s --inspect\n", argv[0]);
        fprintf(stderr, "   or: %s --json-inspect\n", argv[0]);
        return EXIT_FAILURE;
    }

    load_config(&cfg);
    if (strcmp(argv[1], "--json-inspect") == 0) {
        json_inspect_mode = 1;
        exec_path = cfg.shell_path;
    } else if (strcmp(argv[1], "--inspect") == 0) {
        inspect_mode = 1;
        exec_path = cfg.shell_path;
    } else if (strcmp(argv[1], "--shell") == 0) {
        shell_mode = 1;
        build_shell_command_argv(&cfg, argc, argv, &child_argv);
        exec_path = child_argv[0];
    } else {
        child_argv = &argv[1];
        exec_path = child_argv[0];
    }

    create_leaf_cgroup(&cfg, &cgroup_paths);
    apply_cgroup_limits(&cfg, &cgroup_paths, exec_path);

    debug_log(&cfg, "cgroup.backend=%s", cfg.cgroup_mode == CGROUP_MODE_V2 ? "v2" : "v1");
    debug_log(&cfg, "leaf cgroup: %s", cgroup_paths.leaf_dir);
    debug_log(&cfg, "exec=%s", exec_path);
    debug_log(&cfg, "memory.max=%" PRIu64, cfg.memory_max);
    debug_log(&cfg, "memory.swap.max=%" PRIu64, cfg.memory_swap_max);
    debug_log(&cfg, "tmpfs.size=%" PRIu64, cfg.tmpfs_size);
    debug_log(&cfg, "cpu.max=%" PRIu64 " %" PRIu64, cfg.cpu_quota_us, cfg.cpu_period_us);
    debug_log(&cfg, "pids.max=%" PRIu64, cfg.pids_max);
    debug_log(&cfg, "fsize.max=%" PRIu64, cfg.fsize_max);

    if (pipe(sync_pipe) != 0) {
        fail_errno("pipe");
    }

    child_pid = fork();
    if (child_pid < 0) {
        fail_errno("fork");
    }

    if (child_pid == 0) {
        close(sync_pipe[1]);

        while (read(sync_pipe[0], &sync_buf, 1) > 0) {
        }
        close(sync_pipe[0]);

        if (prctl(PR_SET_PDEATHSIG, SIGKILL) != 0) {
            fail_errno("prctl(PR_SET_PDEATHSIG)");
        }
        remount_host_root_readonly(&cfg);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            fail_errno("prctl(PR_SET_NO_NEW_PRIVS)");
        }

        if (shell_mode) {
            configure_shell_environment(&cfg);
            print_shell_banner(&cfg);
        }
        if (inspect_mode) {
            print_inspect_report(&cfg, &cgroup_paths, exec_path);
            _exit(EXIT_SUCCESS);
        }
        if (json_inspect_mode) {
            print_json_inspect_report(&cfg, &cgroup_paths, exec_path);
            _exit(EXIT_SUCCESS);
        }

        apply_rlimits(&cfg);
        execv(exec_path, child_argv);
        fail_errno("execv");
    }

    close(sync_pipe[0]);
    g_child_pid = child_pid;
    install_signal_forwarders();

    move_pid_to_cgroup(&cfg, &cgroup_paths, child_pid);
    close(sync_pipe[1]);

    {
        int exit_code = wait_for_child(child_pid);
        cleanup_cgroup(&cfg, &cgroup_paths);
        return exit_code;
    }
}
