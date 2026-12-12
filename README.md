# C-Spinlock

Spinlocks for **confidential virtual machines** (Intel TDX), implemented inside the guest.

## The problem

In a confidential VM the host is untrusted, so the guest gets no help from it: hardware
spin detection (pause-loop exiting) is unavailable, and paravirtual hints about vCPU
scheduling cannot be trusted. When the host deschedules a vCPU that holds a spinlock, or
that is next in line for it, every other waiter keeps spinning on a lock that nobody can
release or take. These are **lock-holder preemption (LHP)** and **lock-waiter preemption
(LWP)**, and they waste CPU time the VM pays for.

## What C-Spinlock does

C-Spinlock keeps Linux's queued spinlock (qspinlock) and adds two mechanisms that work
only from information the guest measures itself:

1. **LRM, lock requester migration (prevents LHP/LWP).** When a thread is about to take a
   lock on a vCPU that is likely to be preempted before it finishes, the kernel first moves
   the thread to a healthier vCPU. The move happens before the thread joins the lock queue.
2. **LWH, lock waiter handling (limits the damage when prevention fails).** Waiters halt
   early instead of spinning behind a preempted holder or waiter. On release the lock can
   skip over paused waiters, and a newcomer can take a free lock that no queued waiter is
   ready to take.

Both rely on **vitals**, cheap per-vCPU measurements taken from the guest's own TSC:

- **capacity**: the share of time the vCPU actually runs;
- **preemption detection**: gaps in the scheduler tick;
- **heartbeats**: timestamps holders and waiters publish, so a stale one marks a paused thread.

LRM uses two gates. **Gate 1** asks whether the vCPU's capacity is low. **Gate 2** asks
whether the critical section (its shortest observed length, c_min) would still fit in the
time the vCPU usually runs between preemptions. A BPF program then picks the destination
vCPU with the most capacity.

User-level locks get the same treatment through a small **user-level lock** (Algorithm 1
in the paper). It spins, then sleeps when the holder's heartbeat goes stale, and asks the
kernel to migrate the requester through a new system call (number 470).

```mermaid
flowchart LR
  subgraph guest["Guest kernel (Linux v6.17 + patches)"]
    V["vitals<br/>capacity, preemptions, heartbeats"]
    LRM["LRM<br/>move requesters off dying vCPUs"]
    LWH["LWH<br/>halt, skip and steal in the qspinlock slow path"]
    V --> LRM
    V --> LWH
  end
  SEL["BPF selector<br/>picks the destination vCPU"] --> LRM
  CAP["capacity daemon<br/>per-vCPU capacity"] --> LRM
  ULK["user-level lock<br/>Algorithm 1, syscall 470"] --> LRM
```

This is the research code in the state used for the evaluation of the submitted paper.
It is not packaged and has no installer.

## What is in this repository

| Path | What it is |
|---|---|
| `kernel/0001-ivh-guest-kernel.patch` | The guest kernel: vitals, LRM, LWH, the scheduler BPF hooks, and the extended rseq area plus system call 470 |
| `kernel/0002-libbpf-sched-section.patch` | libbpf/bpftool support for the scheduler BPF programs |
| `kernel/ivh.config` | Kernel config options the code needs |
| `userspace/bpf/` | BPF selector: chooses where LRM moves a thread |
| `userspace/vcap/` | Capacity daemon: measures per-vCPU capacity and hands it to the kernel |
| `userspace/lock/` | The user-level lock (header only) |
| `userspace/reference-client/` | A microbenchmark that exercises the user-level lock and LRM |
| `scripts/` | Build the kernel, switch between C-Spinlock and the PV baseline, and check the status |

In the code, every identifier starts with `ivh_` and every run-time setting is a kernel
sysctl named `kernel.ivh_*`.

## Setup

### Quick start (scripts)

Inside the guest VM:

```sh
scripts/build-kernel.sh c-spinlock-build --install    # clone Linux v6.17, apply the patches, build and install
# reboot the guest into 6.17.0-cspinlock+, then:
sudo scripts/arm.sh full          # turn C-Spinlock on (LRM + LWH) with the evaluated settings
sudo scripts/status.sh 10         # show the mode, the daemons, and migrations over 10 s
sudo scripts/arm.sh pv            # switch to the PV-spinlock baseline
```

| Script | What it does |
|---|---|
| `scripts/build-kernel.sh [DIR] [--install]` | Clones Linux v6.17 into `DIR/linux` (default `./c-spinlock-build`), applies both patches, merges `kernel/ivh.config`, and builds. `--install` also installs the kernel and modules. `LINUX_SRC=` reuses a local v6.17 tree instead of cloning; `BASE_CONFIG=` starts from your own config instead of `defconfig`. |
| `scripts/arm.sh full [TAU_US]` | Applies the evaluation's full configuration: the vitals calibration, LWH, and LRM. It starts the capacity daemon and the BPF selector (building them on first use; the selector needs the patched tree, `KSRC=`, default `./c-spinlock-build/linux`) and fills the selector's parameters. `TAU_US` is the waiter staleness threshold (default 150 us), converted to TSC cycles for this machine. Every setting is read back; the script stops at the first one that did not take. |
| `scripts/arm.sh pv` | The paravirt-spinlock baseline: all mechanisms off, the selector and the capacity daemon stopped. |
| `scripts/status.sh [SECONDS]` | Shows the current mode, the main LWH and LRM settings, whether the daemons run, the selector's parameters, the number of migrations (optionally counted over `SECONDS`), and how candidate destination vCPUs were accepted or rejected. |

Needs: `git`, `gcc`, `make`, `flex`, `bison`, `libelf`, `pahole`, `clang`, `bpftool`, `python3`.
LRM only migrates when the host actually takes CPU time from the guest's vCPUs, so on an
idle host `status.sh` shows no migrations.

### Manual setup

The scripts automate the steps below.

#### Kernel

Base: upstream Linux **v6.17** (commit `e5f0a698b34ed76002dc5cff3804a61c80233a7a`).

<details>
<summary>Apply and build</summary>

```sh
git clone --branch v6.17 --depth 1 https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git
cd linux
git apply /path/to/kernel/0001-ivh-guest-kernel.patch
git apply /path/to/kernel/0002-libbpf-sched-section.patch
make defconfig                    # or start from a distribution config
scripts/kconfig/merge_config.sh -m .config /path/to/kernel/ivh.config
make olddefconfig
make -j"$(nproc)"
sudo make modules_install install
```

Boot the guest on this kernel. `CONFIG_DEBUG_INFO_BTF=y` needs `pahole`.

</details>

The boot-time sysctl defaults leave the mechanisms off. They are switched on
at run time through `kernel.ivh_*` (see the configuration list below and the
comment on each sysctl in the patch).

#### User space

<details>
<summary>BPF selector</summary>

Needs `clang`, `bpftool`, `libelf`, `zlib`, and the BTF of the running patched
kernel. Build it inside the patched kernel tree, so that it links the libbpf
from patch 0002:

```sh
cp userspace/bpf/MY_ivh_atc.bpf.c userspace/bpf/MY_ivh_atc.c <linux>/tools/bpf/
cd <linux>/tools/bpf
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
make MY_ivh_atc
sudo ./MY_ivh_atc
```

`vmlinux.h` and the skeleton `MY_ivh_atc.skel.h` are generated and not
shipped. Selector parameters are in the `ivh_cfg` BPF array map
(`bpftool map update name ivh_cfg ...`), documented in `MY_ivh_atc.bpf.c`.

</details>

<details>
<summary>Capacity daemon (vcap)</summary>

```sh
cd userspace/vcap && make
sudo ./vcap -p 200 -s 5000
```

It reads `tsc_khz` from `/proc/ivh_cpu_stats` and writes per-vCPU capacity to
`/proc/ivh_cap_write`. The kernel uses these values when
`kernel.ivh_cap_writer=1` and `kernel.ivh_cap_source=3`.

</details>

<details>
<summary>User-level lock and reference client</summary>

`ivh_adaptive_futex_lock.h` is header-only (x86_64 Linux): initialise a
`struct ivh_afl_lock` with `ivh_afl_init()` (or `ivh_afl_init_shared()`), then
call `ivh_afl_lock()` / `ivh_afl_unlock()`. `ivh_afl_beat()` publishes the
holder heartbeat inside long critical sections. Run-time overrides are the
`IVH_AFL_*` environment variables documented in the header.

```sh
gcc -O2 -pthread -I userspace/lock -o NHextend userspace/reference-client/NHextend-fin.c
```

Needs glibc 2.35 or newer. Add `-DENABLE_TRACEFS -ltracefs` for tracing. The
client assumes vCPUs 0-7 form the contended set, as in the evaluation setup.

</details>

<details>
<summary>Full-stack sysctl configuration used by the evaluation scripts</summary>

Values written by the evaluation scripts for the full configuration
(LRM + LWH) with the staleness threshold tau = 150 us, expressed in TSC cycles
at 2.2 GHz (330000). The evaluation also varies tau and disables individual
mechanisms. Gate 2's critical-section term is c_min, the shortest critical
section the task has completed (kernel locks and rseq publishers alike).

Calibration (after every boot):

- `ivh_steal_source=2`, `ivh_cap_source=3`, `ivh_selection_trylock=1`, `ivh_migrate_mechanism=0`
- `ivh_uc_enabled=1`, `ivh_uc_used_source=0`, `ivh_uc_min_steal_ns=500000`, `ivh_uc_window_ns=200000000`, `ivh_uc_duty_ns=0`, `ivh_uc_ema_alpha_q16=868`, `ivh_uc_min_avail_pct=10`
- `ivh_tks_deadband_ns=1000`, `ivh_tks_idle_sub=0`, `ivh_tks_phase_pct=0`, `ivh_tks_carry_ticks=8`, `ivh_tks_duty_pct=100`, `ivh_tks_sampler_ns=0`

Spinning (LWH):

- `ivh_adaptive_mode=2`, `ivh_pv_preempt_src=2`, `ivh_pv_tier1_confirm=0`, `ivh_pv_irqoff_halt=0`, `ivh_adaptive_irqoff_bail_gate=3`
- `ivh_pv_spin_threshold=32768`, `ivh_pv_beat_publish_mask=255`, `ivh_pv_tier1_enable=1`, `ivh_pv_tier1_halt_min=22000`, `ivh_pv_trylock_relaxed=0`, `ivh_pv_tier2_enable=1`
- `ivh_head_bypass_enable=1`, `ivh_head_bypass_probe=1`, `ivh_head_bypass_runs=1`, `ivh_head_bypass_hold=0`, `ivh_head_bypass_max=4`
- `ivh_cs_track_enabled=1`, `ivh_cs_owner_enable=1`, `ivh_cs_owner_clear=1`, `ivh_cs_owner_fast=0`, `ivh_cs_scan=1`, `ivh_cs_criterion=1`, `ivh_cs_head_probe=1`, `ivh_cs_head_bail=1`, `ivh_cs_owed_ticks=1`
- `ivh_pv_evict_enable=1`, `ivh_pv_evict_node_stamp=1`, `ivh_pv_evict_lookahead=1`, `ivh_pv_requeue_nosteal=1`, `ivh_pv_evict_hop_cap=2`, `ivh_pv_requeue_max=4`, `ivh_pv_skip_point=0`, `ivh_pv_evict_cheap_now=0`
- `ivh_pv_beat_threshold=330000`, `ivh_pv_evict_threshold=330000`, `ivh_cs_noise_cycles=330000`, `ivh_cs_tick_period=330000`
- `ivh_slowpath_wait_measure=1`

Migration (LRM):

- `ivh_universal_eligible=1`, `ivh_rcu_guard=0`, `ivh_capacity_threshold=1010`, `ivh_time_left_threshold_ns=2500000`, `ivh_max_concurrent=8`
- `ivh_cap_writer=1` (with `vcap` running), `ivh_ucw_max_age_ns=16000000000`
- selector map `ivh_cfg`: key 0 = `ivh_cap_source` (3), key 2 = 8000 (us), key 3 = TSC frequency in kHz

The stock-PV baseline is `ivh_adaptive_mode=0` with every mechanism above off
and `ivh_pv_spin_threshold=32768`.

</details>

## Licences

- Kernel patches: GPL-2.0, as the Linux kernel. The scheduler BPF program type
  and the libbpf/bpftool changes derive from the vSched project
  (https://github.com/vSched).
- `userspace/vcap`: modified vSched vCapacity, Apache-2.0 (`LICENSE`, `NOTICE`).
- `userspace/bpf`: SPDX identifiers in each file.
