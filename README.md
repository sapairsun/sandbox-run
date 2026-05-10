# sanbox-run

`sanbox-run` is a lightweight Linux sandbox launcher implemented in C. It enables various AI Agents to run within a relatively secure sandbox, mitigating potential risks posed by AI Agents. It runs a target executable inside a dedicated cgroup sandbox with configurable CPU, memory, process-count, and file-size limits, while forwarding all positional arguments to the target unchanged.

## Features

- Linux-first implementation using `fork`/`exec` plus cgroups, preferring cgroup v2 and automatically falling back to cgroup v1 when needed, without building a full container runtime.
- The sandboxed process sees the host `/` through a private mount namespace where the host root tree is remounted read-only, so host files remain readable/executable but cannot be deleted or modified.
- A private writable `tmpfs` is mounted at `/tmp` and `/var/tmp` inside the sandbox for temporary files.
- The sandbox can optionally bind-mount a configurable host directory onto the sandbox user's home directory and update `HOME` accordingly.
- `--shell` starts an interactive shell inside the sandbox; extra arguments after `--shell` are passed directly to that shell.
- Default `--shell` sessions use a controlled prompt like `root@sandbox-shell:...#` and disable common profile/prompt overrides such as Conda's `(base)` prefix.
- `--inspect` initializes the sandbox and prints the effective mount, home, and cgroup state without entering a shell.
- `--json-inspect` initializes the sandbox and prints the same effective state as machine-readable JSON for scripts and CI.
- Positional CLI contract:

```bash
./build/sanbox-run /path/to/program arg1 arg2 ...
```

Interactive shell:

```bash
./build/sanbox-run --shell
./build/sanbox-run --shell -lc 'echo hello from sandbox'
./build/sanbox-run --inspect
./build/sanbox-run --json-inspect
```

- Resource limits are configured through environment variables so the first positional argument always remains the target executable path.
- The codebase targets Linux directly; on non-Linux hosts, use the Docker-based build/test flow.

## Runtime Requirements

- Linux kernel with cgroups enabled. `sanbox-run` prefers cgroup v2 and auto-detects its mount point; if v2 is unavailable, it falls back to cgroup v1 `cpu` and `memory` controller mounts.
- Permission to create and manage child cgroups. In practice this usually means running as `root`, or inside a privileged container with writable cgroup fs.

## Configuration

Environment variables:

- `SANBOX_MEM_MAX`: memory limit in bytes. Default: `268435456`.
- `SANBOX_SWAP_MAX`: swap limit in bytes. Default: `0` for a hard in-memory cap.
- `SANBOX_TMPFS_SIZE`: private `/tmp` and `/var/tmp` size in bytes. Default: `67108864`.
- `SANBOX_HOME_SOURCE`: host directory to bind into the sandbox as the user's home directory. Optional.
- `SANBOX_HOME_TARGET`: sandbox path to use as the home directory mount point. Defaults to the current `HOME`, or `/root` if unset.
- `SANBOX_SHELL`: shell executable used by `--shell`. Defaults to `SHELL`, then `/bin/bash`, then `/bin/sh`.
- `SANBOX_CPU_QUOTA_US`: CPU quota in microseconds. Default: `50000`.
- `SANBOX_CPU_PERIOD_US`: CPU period in microseconds. Default: `100000`.
- `SANBOX_PIDS_MAX`: maximum number of processes. Default: `64`.
- `SANBOX_FSIZE_MAX`: max file size in bytes enforced via `RLIMIT_FSIZE`. Default: `67108864`.
- `SANBOX_IO_RBPS`: read bytes-per-second limit for the target device. Optional.
- `SANBOX_IO_WBPS`: write bytes-per-second limit for the target device. Optional.
- `SANBOX_IO_RIOPS`: read IOPS limit for the target device. Optional.
- `SANBOX_IO_WIOPS`: write IOPS limit for the target device. Optional.
- `SANBOX_CGROUP_ROOT`: cgroup v2 mount path. Optional when auto-detection works; set it explicitly if your system mounts cgroup v2 in a non-standard location.
- `SANBOX_CGROUP_V1_CPU_ROOT`: cgroup v1 `cpu` controller mount path. Optional override for v1 fallback.
- `SANBOX_CGROUP_V1_MEMORY_ROOT`: cgroup v1 `memory` controller mount path. Optional override for v1 fallback.
- `SANBOX_CGROUP_V1_PIDS_ROOT`: cgroup v1 `pids` controller mount path. Optional override for v1 fallback.
- `SANBOX_CGROUP_V1_BLKIO_ROOT`: cgroup v1 `blkio` controller mount path. Optional override for v1 fallback.
- `SANBOX_GROUP_PREFIX`: cgroup namespace prefix. Default: `sanbox-run`.
- `SANBOX_ALLOW_CGROUP_EVICT`: if set to `1`, allows `sanbox-run` to move existing processes out of a populated cgroup before enabling subtree controllers. Intended for delegated container test environments only.
- `SANBOX_DEBUG`: set to `1` to print effective cgroup paths and limits.

## Build

On Linux:

```bash
make
```

On macOS or other non-Linux hosts:

```bash
make docker-build
```

## Test

On Linux:

```bash
make test-linux
```

On non-Linux hosts:

```bash
make docker-test
```

The Docker-based test uses `--privileged` because writable cgroup v2 access is required for integration testing.
