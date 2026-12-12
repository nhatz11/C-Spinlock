# vCapacity: Capacity prober for vSched
![vSched](https://img.shields.io/badge/vSched-vCapacity-blue)
![License](https://img.shields.io/badge/License-Apache%202.0-green)

**This component is a modified copy of vCapacity from the vSched project (https://github.com/vSched/vsched_main), Apache-2.0; see LICENSE and NOTICE.**

This copy runs on the patched guest kernel of this repository, not on the vSched kernel: it reads `tsc_khz` from `/proc/ivh_cpu_stats`, measures steal from TSC gaps seen by pinned workers, and writes per-vCPU capacity to `/proc/ivh_cap_write` (used by the kernel when `kernel.ivh_cap_writer=1`). The text below is the original vCapacity README.


## Overview

vCapacity uses a cooperative and multi-phase sampling approach to measure the dynamic capacity of vCPUs in a virtual machine. It provides accurate capacity information without requiring hypervisor modifications, enabling better scheduling decisions in vSched.




## Parameters and Configuration

It is reccomended that you use vCap's default options.

### Auto-Configuration

vCapacity can automatically increase and decrease profiling time based on vCPU activity, 
enabling greater performance. Essentially, each vCPU needs to be some minimum level of active, and
there needs to be at least one maximally active vCPU, and if these conditions are met, an accurate
view of capacity is likely met.

This can be disabled and reenabled with the -o flag


#### Details

| Flag  | Description | Default Value
| ------------- | ------------- | ------------- |
| -v  | Verbose  | False  |
| -p  | Profiling time (ms)  | 100  |
| -d  | Decay Length (Number of runs before EMA discounts by 50%)  | 2 |
| -c  | Context Window (how many runs have data stored) | 5 |
| -s  | Sleep time (ms)  | 1000  |
| -i  |  Heavy Profile Interval | 5 |
| -o  |  Enable Optimizations | True |



