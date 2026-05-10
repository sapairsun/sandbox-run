# Debug Session: `root-remount-state` [OPEN]

## Symptom

- In `sanbox-run --shell`, banner shows `root.mount: ro,relatime`.
- Inside the shell, `cat /proc/mounts` shows duplicated `/` mount entries, including a trailing `/dev/vda1 / ext4 rw,relatime 0 0`.
- User expectation: root mount should be effectively read-only inside the sandbox.

## Environment

- Project: `sanbox-run`
- Platform: Linux
- Cgroup backend observed: `v1`
- Shell evidence supplied by user from inside sandbox session

## Initial Hypotheses

1. The root mount is first remounted `ro`, but a later bind/remount sequence reintroduces a writable view for `/`.
2. `/proc/mounts` on this kernel reflects both original and remounted layers, while the writable line is the effective one.
3. The current `mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)` sequence is insufficient for `/` on this host and needs additional flags or a different order.
4. Another mount namespace entry under `/` is keeping the parent superblock writable, so the final `/` remount does not become authoritative.
5. The code path behaves differently on this host's ext4 + cgroup v1 environment than in the Ubuntu 24.04 container used previously.

## Plan

1. Instrument mount-remount flow only.
2. Reproduce on the target-style environment if possible.
3. Compare pre/post remount observations from `/proc/self/mountinfo` and `/proc/mounts`.
4. Apply minimal fix only after evidence confirms the root cause.

## Evidence Collected

### Pre-fix

- In Ubuntu 24.04 container reproduction, after `make_mount_readonly("/")`:
  - `/proc/self/mountinfo` contained:
    - one `/` entry with `ro`
    - a second `/` entry stacked on top with `rw`
  - `/proc/mounts` also contained two `/` entries:
    - one `ro`
    - one trailing `rw`
- This matches the user's host evidence and falsifies the assumption that the root mount ended up effectively read-only.

### Confirmed Root Cause

- The old implementation used `mount(path, path, NULL, MS_BIND, NULL)` even for `/`.
- On the tested kernels, self-binding `/` created a second top-level `/` mount.
- The subsequent remount marked the lower layer `ro`, while the newly stacked upper `/` mount stayed `rw`.
- `describe_mount_point("/")` also returned the first matching `/` record, which could misleadingly report the lower `ro` entry instead of the effective topmost one.

## Fix Applied

1. Remove the unnecessary self-bind step from `make_mount_readonly()`.
2. Remount the existing mount point directly with:
   - `mount(NULL, path, NULL, MS_REMOUNT | MS_BIND | MS_RDONLY, NULL)`
3. Keep `describe_mount_point()` scanning to the last matching `/` record for accurate reporting.

## Post-fix Verification

- Container verification with `SANBOX_DEBUG=1` now shows:
  - one `/` entry in `/proc/self/mountinfo`
  - one `/` entry in `/proc/mounts`
  - both are `ro`
- `touch /.__sanbox-ro-test` fails with `Read-only file system`.
- The previous host-style failure mode `/: Device or resource busy` no longer reproduces in the container after the fix.
- Automated regression covers:
  - `touch /.__sanbox-ro-test` must fail
  - `grep " / " /proc/mounts` must contain `ro` and must not contain `rw`

## Status

- Code fix implemented
- Container regression passed
- Waiting for user verification on the target host
