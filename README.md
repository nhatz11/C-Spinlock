# C-Spinlock: code for the submitted evaluation

This repository holds the research code of **C-Spinlock**, an in-guest queued
spinlock for confidential VMs (evaluated on Intel TDX guests), in the state used
for the evaluation of the submitted paper. It is research code. It is not
packaged and has no install path.

Code identifiers use the prefix `ivh_`. Runtime tunables are kernel sysctls
named `kernel.ivh_*`.

```mermaid
flowchart LR
  subgraph guest["Guest kernel (Linux v6.17 + 0001/0002)"]
    V["vitals<br/>TSC heartbeat, CS stamps,<br/>preemption detector"]
    LWH["LWH<br/>lock waiter handling<br/>(paravirt qspinlock slow path)"]
    LRM["LRM<br/>lock requester migration<br/>(pre-lock gates, sched BPF hooks)"]
    V --> LWH
    V --> LRM
  end
  BPF["BPF selector<br/>MY_ivh_atc"] -- "sched/ hooks:<br/>pick destination vCPU" --> LRM
  VCAP["capacity daemon<br/>vcap"] -- "/proc/ivh_cap_write" --> LRM
  ULK["user-level lock (Algorithm 1)<br/>ivh_adaptive_futex_lock.h"] -- "extended rseq +<br/>ivh_cs_enter (syscall 470)" --> LRM
```

| Component | Path | What it is |
|---|---|---|
| Guest kernel patch | `kernel/0001-ivh-guest-kernel.patch` | LWH (adaptive spinning and halting in the paravirt qspinlock slow path, holder/waiter detection, waiter skipping), LRM (pre-lock migration gates, `BPF_PROG_TYPE_SCHED` hooks derived from vSched), the vitals (TSC heartbeat, critical-section timing, TSC-based preemption detector), extended rseq ABI and `ivh_cs_enter` (x86_64 syscall 470), `/proc/ivh_cpu_stats` and `/proc/ivh_cap_write` |
| libbpf/bpftool patch | `kernel/0002-libbpf-sched-section.patch` | `SEC("sched/...")` support in libbpf and bpftool (derived from vSched); applies on top of 0001 |
| Kconfig fragment | `kernel/ivh.config` | options the code depends on and the values it was evaluated with |
| BPF selector | `userspace/bpf/` | `MY_ivh_atc.bpf.c` (destination selection for LRM) and its loader `MY_ivh_atc.c` |
| Capacity daemon | `userspace/vcap/` | modified vSched vCapacity: per-vCPU capacity from TSC gaps, written to the kernel |
| User-level lock | `userspace/lock/ivh_adaptive_futex_lock.h` | header-only adaptive futex lock (spin, then sleep on a stale holder heartbeat) |
| Reference client | `userspace/reference-client/NHextend-fin.c` | microbenchmark that uses the lock, registers the extended rseq area and calls `ivh_cs_enter` |

## Kernel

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

## User space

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
