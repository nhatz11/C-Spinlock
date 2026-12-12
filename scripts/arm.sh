#!/bin/bash
# Switch a guest running the C-Spinlock kernel between the full configuration and the
# paravirt-spinlock (PV) baseline, with the settings used in the evaluation.
#
# usage: sudo scripts/arm.sh full [TAU_US]    LRM + LWH (TAU_US: waiter staleness threshold, default 150)
#        sudo scripts/arm.sh pv               baseline: mechanisms off, selector and capacity daemon stopped
# environment:
#   KSRC   patched kernel source tree, used once to build the BPF selector
#          (default: ./c-spinlock-build/linux, as created by scripts/build-kernel.sh)
#   LOGDIR where the daemons log (default: /var/log)
# Every sysctl write is read back; the script stops at the first value that did not stick.
set -uo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
KSRC=${KSRC:-$PWD/c-spinlock-build/linux}
LOGDIR=${LOGDIR:-/var/log}
MODE=${1:-}
TAU_US=${2:-150}
S=/proc/sys/kernel

die() { echo "arm.sh: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root"
[ -r /proc/ivh_cpu_stats ] && [ -e $S/ivh_adaptive_mode ] || die "this kernel is not the C-Spinlock kernel"
TSC_KHZ=$(head -1 /proc/ivh_cpu_stats | grep -oE 'tsc_khz=[0-9]+' | cut -d= -f2)
[ -n "$TSC_KHZ" ] && [ "$TSC_KHZ" -gt 0 ] || die "cannot read tsc_khz from /proc/ivh_cpu_stats"

# set name=value ... : write each sysctl, then read it back
set_all() {
	local kv k v got
	for kv in "$@"; do
		k=${kv%%=*}; v=${kv#*=}
		[ -e "$S/$k" ] || die "missing sysctl $k"
		echo "$v" > "$S/$k" 2> /dev/null
		got=$(cat "$S/$k")
		[ "$got" = "$v" ] || die "$k: wrote $v, reads $got"
	done
}

stop_daemons() {
	pkill -x MY_ivh_atc 2> /dev/null
	pkill -x vcap 2> /dev/null
	sleep 1
}

start_vcap() {
	local bin=$REPO/userspace/vcap/vcap
	[ -x "$bin" ] || make -s -C "$REPO/userspace/vcap" || die "vcap build failed"
	if ! pgrep -x vcap > /dev/null; then
		setsid nohup "$bin" -p 200 -s 5000 > "$LOGDIR/c-spinlock-vcap.log" 2>&1 < /dev/null &
		sleep 2
	fi
	pgrep -x vcap > /dev/null || die "vcap did not start (see $LOGDIR/c-spinlock-vcap.log)"
}

start_selector() {
	local d=$KSRC/tools/bpf bin
	bin=$d/MY_ivh_atc
	if [ ! -x "$bin" ]; then
		[ -d "$d" ] && [ -e "$KSRC/.c-spinlock-patched" ] || die "no patched kernel tree at KSRC=$KSRC (needed once to build the selector)"
		cp "$REPO/userspace/bpf/MY_ivh_atc.bpf.c" "$REPO/userspace/bpf/MY_ivh_atc.c" "$d/"
		bpftool btf dump file /sys/kernel/btf/vmlinux format c > "$d/vmlinux.h" || die "bpftool btf dump failed"
		make -s -C "$d" MY_ivh_atc > "$LOGDIR/c-spinlock-selector-build.log" 2>&1 \
			|| die "selector build failed (see $LOGDIR/c-spinlock-selector-build.log)"
	fi
	if ! pgrep -x MY_ivh_atc > /dev/null; then
		setsid nohup "$bin" > "$LOGDIR/c-spinlock-selector.log" 2>&1 < /dev/null &
	fi
	local i
	for i in $(seq 40); do bpftool map lookup name ivh_cfg key 0 0 0 0 > /dev/null 2>&1 && break; sleep 0.25; done
	pgrep -x MY_ivh_atc > /dev/null || die "selector did not start (see $LOGDIR/c-spinlock-selector.log)"
}

# selector parameters: key 0 = capacity source, key 2 = destination freshness floor (us), key 3 = TSC kHz
set_cfg() {
	local k=$1 v=$2 got
	bpftool map update name ivh_cfg key $k 0 0 0 value $((v & 255)) $(((v >> 8) & 255)) $(((v >> 16) & 255)) $(((v >> 24) & 255)) \
		|| die "ivh_cfg[$k] update failed"
	got=$(bpftool -j map lookup name ivh_cfg key $k 0 0 0 | grep -oE '"value": ?[0-9]+' | grep -oE '[0-9]+$')
	[ "$got" = "$v" ] || die "ivh_cfg[$k]: wrote $v, reads $got"
}

case "$MODE" in
full)
	TAU=$((TAU_US * TSC_KHZ / 1000))   # staleness threshold in TSC cycles
	echo "arm.sh: full configuration, tau = $TAU_US us = $TAU cycles at $TSC_KHZ kHz"
	set_all ivh_universal_eligible=0  # no migrations while reconfiguring
	# calibration of the vitals
	set_all ivh_steal_source=2 ivh_cap_source=3 ivh_selection_trylock=1 ivh_migrate_mechanism=0 \
		ivh_uc_enabled=1 ivh_uc_used_source=0 ivh_uc_min_steal_ns=500000 ivh_uc_window_ns=200000000 \
		ivh_uc_duty_ns=0 ivh_uc_ema_alpha_q16=868 ivh_uc_min_avail_pct=10 \
		ivh_tks_deadband_ns=1000 ivh_tks_idle_sub=0 ivh_tks_phase_pct=0 ivh_tks_carry_ticks=8 \
		ivh_tks_duty_pct=100 ivh_tks_sampler_ns=0
	# LWH: lock waiter handling in the qspinlock slow path
	set_all ivh_pv_beat_threshold=$TAU ivh_pv_evict_threshold=$TAU ivh_cs_noise_cycles=$TAU ivh_cs_tick_period=$TAU \
		ivh_adaptive_mode=2 ivh_pv_preempt_src=2 ivh_pv_tier1_confirm=0 ivh_pv_irqoff_halt=0 \
		ivh_adaptive_irqoff_bail_gate=3 \
		ivh_pv_spin_threshold=32768 ivh_pv_beat_publish_mask=255 ivh_pv_tier1_enable=1 \
		ivh_pv_tier1_halt_min=22000 ivh_pv_trylock_relaxed=0 ivh_pv_tier2_enable=1 \
		ivh_head_bypass_enable=1 ivh_head_bypass_probe=1 ivh_head_bypass_runs=1 ivh_head_bypass_hold=0 \
		ivh_head_bypass_max=4 \
		ivh_cs_track_enabled=1 ivh_cs_owner_enable=1 ivh_cs_owner_clear=1 ivh_cs_owner_fast=0 ivh_cs_scan=1 \
		ivh_cs_criterion=1 ivh_cs_head_probe=1 ivh_cs_head_bail=1 ivh_cs_owed_ticks=1 \
		ivh_pv_evict_enable=1 ivh_pv_evict_node_stamp=1 ivh_pv_evict_lookahead=1 ivh_pv_requeue_nosteal=1 \
		ivh_pv_evict_hop_cap=2 ivh_pv_requeue_max=4 ivh_pv_skip_point=0 ivh_pv_evict_cheap_now=0 \
		ivh_slowpath_wait_measure=1
	# LRM: capacity daemon, BPF selector, gates
	start_vcap
	set_all ivh_ucw_max_age_ns=16000000000 ivh_cap_writer=1
	start_selector
	set_cfg 0 "$(cat $S/ivh_cap_source)"
	set_cfg 2 8000
	set_cfg 3 "$TSC_KHZ"
	set_all ivh_rcu_guard=0 ivh_capacity_threshold=1010 ivh_time_left_threshold_ns=2500000 \
		ivh_max_concurrent=8 ivh_universal_eligible=1
	echo "arm.sh: full configuration armed (scripts/status.sh shows it)"
	;;
pv)
	echo "arm.sh: PV baseline"
	set_all ivh_universal_eligible=0 ivh_cap_writer=0
	stop_daemons
	set_all ivh_adaptive_mode=0 ivh_pv_tier1_enable=0 ivh_pv_tier2_enable=0 \
		ivh_head_bypass_enable=0 ivh_head_bypass_probe=0 \
		ivh_cs_head_bail=0 ivh_cs_head_probe=0 ivh_cs_scan=0 ivh_cs_owner_enable=0 ivh_cs_track_enabled=0 \
		ivh_pv_evict_enable=0 ivh_slowpath_wait_measure=0 ivh_pv_spin_threshold=32768
	echo "arm.sh: PV baseline armed"
	;;
*)
	sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
	exit 1
	;;
esac
