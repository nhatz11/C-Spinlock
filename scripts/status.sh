#!/bin/bash
# Show which configuration a C-Spinlock guest is in and whether LRM is migrating.
# usage: sudo scripts/status.sh [SECONDS]   (SECONDS: also count migrations over this window)
set -uo pipefail
S=/proc/sys/kernel
r() { cat "$S/$1" 2> /dev/null || echo "-"; }

[ -r /proc/ivh_cpu_stats ] || { echo "not a C-Spinlock kernel ($(uname -r))"; exit 1; }
echo "kernel        $(uname -r), $(head -1 /proc/ivh_cpu_stats | grep -oE 'tsc_khz=[0-9]+')"

if [ "$(r ivh_universal_eligible)" = 1 ] && [ "$(r ivh_adaptive_mode)" = 2 ]; then mode="full (LRM + LWH)"
elif [ "$(r ivh_universal_eligible)" = 1 ]; then mode="LRM only"
elif [ "$(r ivh_adaptive_mode)" = 2 ]; then mode="LWH only"
elif [ "$(r ivh_adaptive_mode)" = 0 ]; then mode="PV baseline"
else mode="other (ivh_adaptive_mode=$(r ivh_adaptive_mode))"; fi
echo "mode          $mode"
echo "LWH           adaptive_mode=$(r ivh_adaptive_mode) tier1=$(r ivh_pv_tier1_enable) tier2=$(r ivh_pv_tier2_enable)" \
     "head_bypass=$(r ivh_head_bypass_enable) skip=$(r ivh_pv_evict_enable) beat_threshold=$(r ivh_pv_beat_threshold) cycles"
echo "LRM           eligible=$(r ivh_universal_eligible) capacity_threshold=$(r ivh_capacity_threshold)" \
     "time_left_threshold_ns=$(r ivh_time_left_threshold_ns) max_concurrent=$(r ivh_max_concurrent) cap_writer=$(r ivh_cap_writer)"

run() { local p; p=$(pgrep -x "$1" | head -1); if [ -n "$p" ]; then echo "running (pid $p)"; else echo "not running"; fi; }
echo "vcap          $(run vcap)"
echo "selector      $(run MY_ivh_atc)"
p=$(pgrep -x MY_ivh_atc)
[ -n "$p" ] || exit 0
command -v bpftool > /dev/null || { echo "(bpftool not found: no selector counters)"; exit 0; }

cfg=""
for k in 0 2 3; do cfg="$cfg [$k]=$(bpftool -j map lookup name ivh_cfg key $k 0 0 0 2> /dev/null | grep -oE '"value": ?[0-9]+' | grep -oE '[0-9]+$')"; done
echo "selector cfg $cfg   (0 capacity source, 2 destination floor us, 3 TSC kHz)"

# bpftool prints map values either formatted (with BTF) or as raw little-endian bytes
PARSE='
import json,sys
def le(b): return int.from_bytes(bytes(int(x,16) for x in b),"little")
def num(v,off,n):
    if isinstance(v,list): return le(v[off:off+n])
    if isinstance(v,dict): return int(v.get("count",0))
    return int(v)
try: d=json.load(sys.stdin)
except Exception: d=[]
what=sys.argv[1]; out={}
NAMES={0:"not in task cpumask",1:"claimed by another move",2:"dest runs a kernel CS",3:"dest runs a waiter",
       4:"dest capacity too low",5:"dest not better than source",6:"dest preempted",9:"accepted (busy dest)",
       10:"accepted (idle dest)",11:"dest holds a user lock",12:"dest margin",13:"dest below freshness floor",
       14:"diag: dest EWMA 0",15:"diag: dest EWMA set"}
for e in d:
    f=e.get("formatted",e); key=f.get("key",e.get("key"))
    key=le(key) if isinstance(key,list) else key
    for v in f.get("values",[]):
        x=v.get("value")
        out[key]=out.get(key,0)+(num(x,40,8) if what=="migs" else num(x,0,8))
if what=="migs": print(sum(out.values()))
else:
    for k in sorted(out):
        if out[k]: print("              %-28s %d" % (NAMES.get(k,"slot %s" % k),out[k]))
'
migs() { bpftool -j map dump name last_migration 2> /dev/null | python3 -c "$PARSE" migs; }
m0=$(migs); echo "migrations    $m0 since the selector started"
if [ -n "${1:-}" ]; then
	sleep "$1"; m1=$(migs)
	echo "              $((m1 - m0)) in the last $1 s"
fi
echo "destination checks (counts per outcome; see REJ_*/ACC_* in MY_ivh_atc.bpf.c)"
bpftool -j map dump name reject_reasons 2> /dev/null | python3 -c "$PARSE" rej
