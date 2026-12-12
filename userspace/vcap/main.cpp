// SPDX-License-Identifier: Apache-2.0
/*
 * Modified copy of vCapacity, the vCPU capacity prober of the vSched project
 * (https://github.com/vSched/vsched_main), licensed under the Apache License,
 * Version 2.0 (see LICENSE and NOTICE in this directory).
 *
 * Modifications: steal is measured from TSC gaps observed by pinned
 * SCHED_FIFO workers instead of /proc/vcap_info and /proc/stat (see the
 * comment block below), and capacity is published to /proc/ivh_cap_write
 * of the patched guest kernel instead of the vSched kernel module.
 */
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <numeric>
#include <pthread.h>
#include <sstream>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/vfs.h>
#include <thread>
#include <unistd.h>
#include <vector>
namespace fs = std::filesystem;
using namespace std;
typedef uint64_t u64;

/* ------------------------------------------------------------------
 * Steal is measured from TSC gaps, not from a host hint.
 *
 * DIFFERENCES FROM vCapacity: exactly two inputs. steal_time is not read
 * from /proc/vcap_info (the vsched_module that serves it is not loaded, and
 * CONFIG_PARAVIRT_TIME_ACCOUNTING is off on this kernel, so it would read
 * zeros), and use_time is not read from /proc/stat (its steal column is
 * always 0 here, and it is quantised to USER_HZ = 10ms giving only ~0-20
 * counts across a whole window).
 *
 * Instead each pinned worker times its OWN spin with __rdtscp and books
 * every interval in which it did not execute. Everything downstream --
 * get_finalized_data()'s used/(used+stolen), the bias-corrected EMA, the
 * straggler cutoff, the banlist, the 1024 scaling -- is as in vCapacity, because
 * feeding it used = window - stolen makes used/(used+stolen) identical to
 * (window - stolen)/window, which is the "of the wall time this vCPU wanted
 * the CPU, what fraction did it get" semantic vcap always had.
 *
 * Three things this must get right, each of which silently corrupts the
 * measurement if missed:
 *   1. The burst runs SCHED_FIFO. At SCHED_IDLE (the original worker class)
 *      any displacement by ordinary guest work is booked as host steal --
 *      wrong, and in the SAME DIRECTION as the true signal, so it would not
 *      look like a bug.
 *   2. Never compare rdtsc against CLOCK_MONOTONIC. The clocksource IS tsc,
 *      so CLOCK_MONOTONIC is derived from it through the vDSO and the
 *      difference carries no steal information at all.
 *   3. __rdtscp's aux is the CPU id. If the thread ever migrates off its
 *      pin, two CPUs' timelines splice and produce enormous fake gaps, so
 *      the id is asserted every window.
 * ------------------------------------------------------------------ */
#include <x86intrin.h>
#include <atomic>
#include <sched.h>
#include <string.h>

/* Gap below this is not a host deschedule. IRQ/softirq is typically
 * ~1-5us; host preemptions are 100us-ms. 20us sits in the empty space
 * between them. Sub-threshold time is accumulated separately and published
 * as a diagnostic. */
u64 gap_threshold_ns = 20000;
int worker_fifo = 1;      /* -F 0 disables, diagnostic only */
u64 tsc_khz_val = 0;      /* read from /proc/ivh_cpu_stats, never hardcoded */

struct gap_acct {
  u64 window_c;    /* raw TSC cycles the burst actually spanned */
  u64 stolen_c;    /* sum of gaps >= threshold */
  u64 subthr_c;    /* sum of gaps below threshold (diagnostic) */
  u64 n_gaps;      /* count of gaps >= threshold */
  u64 migrated;    /* rdtscp aux != pinned cpu, window is invalid */
};
static std::vector<gap_acct> g_gaps;

/* tsc_khz is in kHz, so cycles per ns = tsc_khz / 1e6 (2.2 at 2200000).
 * Getting this off by 1000x fails silently: the 20us gap threshold becomes
 * 20ms, almost no gap is booked, and vcap publishes a flat 1024 on every
 * vCPU -- a perfectly plausible number that happens to mean "no steal
 * anywhere". */
static inline u64 cyc_to_ns(u64 c) {
  return tsc_khz_val ? (u64)((double)c * 1e6 / (double)tsc_khz_val) : 0;
}
static inline u64 ns_to_cyc(u64 n) {
  return tsc_khz_val ? (u64)((double)n * (double)tsc_khz_val / 1e6) : 0;
}

/* tsc_khz comes from the kernel's own header line so userspace never
 * hardcodes 2200000. */
static void read_tsc_khz() {
  FILE *f = fopen("/proc/ivh_cpu_stats", "r");
  if (!f) {
    fprintf(stderr, "vcap: /proc/ivh_cpu_stats missing -- needs the "
                    "patched guest kernel\n");
    exit(1);
  }
  char line[512];
  if (fgets(line, sizeof(line), f)) {
    char *k = strstr(line, "tsc_khz=");
    if (k) tsc_khz_val = strtoull(k + 8, NULL, 10);
  }
  fclose(f);
  if (!tsc_khz_val) {
    fprintf(stderr, "vcap: could not read tsc_khz\n");
    exit(1);
  }
}

static void set_sched(pid_t tid, int policy, int prio) {
  struct sched_param sp;
  memset(&sp, 0, sizeof(sp));
  sp.sched_priority = prio;
  sched_setscheduler(tid, policy, &sp);
}

// initialize global variables
int num_threads = sysconf(_SC_NPROCESSORS_ONLN);
int sleep_length = 1000;
int profile_time = 100;
int decay_length = 2;
int optimization_enabled = 1;
int heavy_profile_interval = 5;
int base_heavy_profiling = 5;
int context_window = 5;
bool verbose = false;
double milliseconds_totick_factor =
    static_cast<double>(sysconf(_SC_CLK_TCK)) / 1000.0;

// Heavy Profiling Utilities
bool awake_workers_flag = false;
// Profiling utilties
int initialized = 0;
int profiler_iter = -1;
chrono::time_point<chrono::_V2::system_clock,
                   chrono::_V2::system_clock::duration>
    endtime;
chrono::time_point<chrono::_V2::system_clock,
                   chrono::_V2::system_clock::duration>
    hard_endtime;

pthread_cond_t prof_cond = PTHREAD_COND_INITIALIZER;
pthread_cond_t heav_prof_cond = PTHREAD_COND_INITIALIZER;
pthread_mutex_t heav_prof_mut = PTHREAD_MUTEX_INITIALIZER;
int heav_ready = 0;

int average_capacity = 500;

float straggler_cutoff = 0.20;
void *run_computation(void *arg);
vector<int> vtop_banlist;
int banned_amount = 0;

std::filesystem::path banlistPath = "../banlist";

// Arguments for each thread
struct thread_args {
  int id;
  int tid = -1;
  pthread_mutex_t mutex;
  u64 *addition_calc;
  double user_time;
};

// structs for raw and processed data
struct raw_data {
  u64 steal_time;
  u64 preempts;
  u64 raw_compute;
  u64 use_time;
  u64 max_latency;
};

struct profiled_data {
  double capacity_perc_stddev;
  double capacity_adj_stddev;
  double latency_stddev;
  double preempts_stddev;

  double capacity_perc_ema;
  double latency_ema;
  double preempts_ema;

  double capacity_perc_ema_a;
  double capacity_adj_ema_a;
  double latency_ema_a;
  double preempts_ema_a;

  deque<double> capacity_perc_hist;
  deque<double> capacity_adj_hist;
  deque<double> latency_hist;
  deque<double> preempts_hist;

  double preempts;
  double capacity_perc;
  double capacity_adj;
  double latency;
  double max_latency;
};

// Math utilities
double calculate_std_dev(const deque<double> &v) {
  if (v.size() == 0) {
    return 0.0;
  }
  double sum = accumulate(v.begin(), v.end(), 0.0);
  double mean = sum / v.size();

  double sq_sum = inner_product(v.begin(), v.end(), v.begin(), 0.0);
  double std_dev = sqrt(sq_sum / v.size() - mean * mean);
  return std_dev;
}

double calculate_ema(int decay_len, double &ema_help, double prev_ema,
                     double new_value) {
  double decay_factor = pow(0.5, (1 / (double)decay_len));
  double newA = (1 + decay_factor * ema_help);
  double result = (new_value + ((prev_ema)*ema_help * decay_factor)) / newA;
  ema_help = newA;
  return result;
}

// parameter utilities
string_view get_option(const vector<string_view> &args,
                       const string_view &option_name) {
  for (auto it = args.begin(), end = args.end(); it != end; ++it) {
    if ((*it == option_name) && (it + 1 != end))
      return *(it + 1);
  }
  return "";
}

bool has_option(const vector<string_view> &args,
                const string_view &option_name) {
  for (auto it = args.begin(), end = args.end(); it != end; ++it) {
    if (*it == option_name)
      return true;
  }

  return false;
};

// Core/Prio utilities
int stick_this_thread_to_core(int core_id) {
  int num_cores = sysconf(_SC_NPROCESSORS_ONLN);
  if (core_id < 0 || core_id >= num_cores)
    return EINVAL;
  cpu_set_t cpuset;
  CPU_ZERO(&cpuset);
  CPU_SET(core_id, &cpuset);

  pthread_t current_thread = pthread_self();
  return pthread_setaffinity_np(current_thread, sizeof(cpu_set_t), &cpuset);
}

void move_thread_to_low_prio(pid_t tid) {
  string path = "/sys/fs/cgroup/lw_prgroup/cgroup.threads";
  ofstream ofs(path, ios_base::app);
  if (!ofs) {
    cerr << "Low priority cGroup cannot be found - Try running the setup "
            "script\n";
    return;
  }
  ofs << tid << "\n";
  ofs.close();
  struct sched_param params;
  params.sched_priority = sched_get_priority_min(SCHED_IDLE);
  sched_setscheduler(tid, SCHED_IDLE, &params);
}

void move_thread_to_high_prio(pid_t tid) {
  string path = "/sys/fs/cgroup/hi_prgroup/cgroup.threads";
  ofstream ofs(path, ios_base::app);
  if (!ofs) {
    cerr << "High priority cGroup cannot be found - Try running the setup "
            "script\n";
    return;
  }
  ofs << tid << "\n";
  ofs.close();
}

// Used as pre-step to moving high/low prio
void move_current_thread() {
  pid_t tid;
  tid = syscall(SYS_gettid);
  string path = "/sys/fs/cgroup/cgroup.procs";
  ofstream ofs(path, ios_base::app);
  if (!ofs) {
    cerr << "Something is wrong with cgroup process- check linux version is "
            "right\n";
    return;
  }
  ofs << tid << "\n";
  ofs.close();
  struct sched_param params;
  params.sched_priority = sched_get_priority_max(SCHED_RR);
  sched_setscheduler(tid, SCHED_RR, &params);
}

/*
 * Replacement for vCapacity's /proc/vcap_info + /proc/stat reader.
 *
 * vCapacity takes a begin snapshot and an end snapshot of two cumulative
 * counters and differences them. The gap accounting is already per-window,
 * so there is nothing to difference: this fills the END snapshot from the
 * workers' accumulators and the BEGIN snapshot with zeros, which makes
 * get_finalized_data()'s `data_end[i].x - data_begin[i].x` return the
 * window value unchanged, so get_finalized_data() is byte-identical to
 * vCapacity's.
 *
 * used_time = window - stolen is what makes its used/(used+stolen) equal
 * (window - stolen)/window. Same formula, same EMA, same 1024 scaling.
 */
void get_cpu_gaps(int cpunum, vector<raw_data> &data_arr) {
  for (int i = 0; i < cpunum; i++) {
    const gap_acct &ga = g_gaps[i];
    u64 win_ns = cyc_to_ns(ga.window_c);
    u64 stolen_ns = cyc_to_ns(ga.stolen_c);

    if (ga.migrated || win_ns == 0) {
      /* Invalid window: report as fully available rather than inventing a
       * number. The kernel-side staleness watchdog is the backstop if this
       * persists. */
      data_arr[i].steal_time = 0;
      data_arr[i].use_time = 1;
      data_arr[i].preempts = 0;
      data_arr[i].max_latency = 0;
      continue;
    }
    if (stolen_ns > win_ns)
      stolen_ns = win_ns;

    data_arr[i].steal_time = stolen_ns;
    data_arr[i].use_time = win_ns - stolen_ns;
    data_arr[i].preempts = ga.n_gaps;
    data_arr[i].max_latency = cyc_to_ns(ga.subthr_c);  /* diagnostic */
  }
}

void zero_raw(int cpunum, vector<raw_data> &data_arr) {
  for (int i = 0; i < cpunum; i++) {
    data_arr[i].steal_time = 0;
    data_arr[i].use_time = 0;
    data_arr[i].preempts = 0;
    data_arr[i].max_latency = 0;
  }
}

void get_cpu_information_unused(int cpunum, vector<raw_data> &data_arr,
                         vector<thread_args *> thread_arg) {
  ifstream f("/proc/vcap_info");
  if (!f.is_open()) {
    cerr << "Check to see if kernel modules have been installed - vsched is "
            "necessary. "
         << endl;
    return;
  }
  string s;

  for (int i = 0; i < cpunum; i++) {
    getline(f, s);
    getline(f, s);
    data_arr[i].preempts = stoull(s);
    getline(f, s);
    data_arr[i].steal_time = stoull(s);
    getline(f, s);
    data_arr[i].max_latency = stoull(s);
  }

  ifstream stat_file("/proc/stat");
  string line;

  // Skip the first line (total CPU stats)
  getline(stat_file, line);
  for (int i = 0; i < cpunum && getline(stat_file, line); i++) {
    istringstream iss(line);
    string cpu;
    u64 user_time, nice_time, system_time;
    if (!(iss >> cpu >> user_time >> nice_time >> system_time)) {
      cerr << "Error reading CPU data for CPU " << i << endl;
      continue;
    }

    if (cpu == "cpu" + to_string(i)) {
      data_arr[i].use_time = user_time + nice_time + system_time;
    } else {
      cerr << "Unexpected CPU identifier: " << cpu << " for index " << i
           << endl;
    }
  }

  // Check if we've read data for all CPUs
  if (stat_file.eof() && cpunum > 0) {
    cerr << "Warning: Reached end of file before reading all CPU data" << endl;
  }
}

// helper function to set context window to be short
void add_to_history(deque<double> &history_list, double item) {
  if (history_list.size() > (size_t)context_window) {
    history_list.pop_front();
  }
  history_list.push_back(item);
}

void set_arguments(const vector<string_view> &arguments) {
  verbose = has_option(arguments, "-v");

  auto set_option_value = [&](const string_view &option, int &target) {
    if (auto value = get_option(arguments, option); !value.empty()) {
      try {
        target = stoi(string(value));
      } catch (const invalid_argument &) {
        throw invalid_argument(string("Invalid argument for option ") +
                               string(option));
      } catch (const out_of_range &) {
        throw out_of_range(string("Out of range argument for option ") +
                           string(option));
      }
    }
  };

  set_option_value("-s", sleep_length);
  set_option_value("-p", profile_time);
  set_option_value("-d", decay_length);
  set_option_value("-c", context_window);
  set_option_value("-i", base_heavy_profiling);
  set_option_value("-o", optimization_enabled);
  {   /* TSC-gap measurement knobs */
    int g = (int)gap_threshold_ns;
    set_option_value("-g", g);
    gap_threshold_ns = (u64)g;
    set_option_value("-F", worker_fifo);
  }
  heavy_profile_interval = base_heavy_profiling;
  num_threads = sysconf(_SC_NPROCESSORS_ONLN);
}

void process_raw_capacity(vector<profiled_data> &data) {
  double sum = accumulate(data.begin(), data.end(), 0.0,
                          [](double total, const profiled_data &pd) {
                            return total + pd.capacity_adj;
                          });
  double mean = sum / data.size();
  for (profiled_data &pd : data) {
    pd.capacity_adj /= mean;
  }
  // raw capacity is meant to capture ARM-big-little architetcture not
  // necessarily frequency fluctuations, so our rounding is quite aggressive
  for (profiled_data &pd : data) {
    if (pd.capacity_adj < 0.5) {
      pd.capacity_adj = 0;
    } else {
      pd.capacity_adj = 1;
    }
  }
  // if the last 5 raw capacities are stable, we can decrease heavy profiling
  // frequency for (profiled_data& pd : data) {
  //   pd.capacity_adj = round(pd.capacity_adj * 2) / 2;
  // }
}

bool checkAndUpdateVtopStatus() {
  /* banlistPath is "../banlist", relative to CWD, and the directory may
   * not exist. Return false instead of throwing so the daemon keeps running:
   * no banlist simply means nothing is banned. */
  std::ifstream inFile(banlistPath / "vtop_stat.txt");
  if (!inFile.is_open()) {
    return false;
  }

  std::string content;
  std::getline(inFile, content);
  inFile.close();

  // Remove any whitespace from the content
  content.erase(std::remove_if(content.begin(), content.end(), ::isspace),
                content.end());

  if (content == "0") {
    return false;
  } else if (content == "1") {
    // Change the content to "0"
    std::ofstream outFile(banlistPath / "vtop_stat.txt", std::ios::trunc);
    if (!outFile.is_open()) {
      return false;
    }
    outFile << "0";
    outFile.close();
    return true;
  } else {
    return false;   /* unrecognised content: not set */
  }
}

void get_finalized_data(int numthreads, double profile_time,
                        vector<raw_data> &data_begin,
                        vector<raw_data> &data_end,
                        vector<profiled_data> &result_arr,
                        vector<thread_args *> thread_arg) {
  double largest_capacity_adj = 0;
  int decay_heavy = 1;
  float total_capacity = 0;
  int total_countable = 0;
  int count = 0;
  double mean = 0.0;
  double M2 = 0.0;

  for (int i = 0; i < numthreads; i++) {
    u64 stolen_pass = data_end[i].steal_time - data_begin[i].steal_time;
    u64 preempts = data_end[i].preempts - data_begin[i].preempts;
    /* use_time arrives from the TSC gap accounting already in
     * NANOSECONDS, so no USER_HZ-tick conversion factor is applied here
     * (one would scale it by 1e7 and make capacity read a flat 1024, i.e.
     * "no steal anywhere"). */
    double used_time =
        (double)(data_end[i].use_time - data_begin[i].use_time);
    if (!(profile_time) == 0) {
      double capacity_perc_1 =
          ((double)(used_time) / (used_time + stolen_pass));
      result_arr[i].capacity_perc = capacity_perc_1;
      if (stolen_pass < 10000) {
        result_arr[i].capacity_perc = 1.0;
      }
    } else {
      result_arr[i].capacity_perc = 0;
    }
    if (vtop_banlist[i]) {
      result_arr[i].capacity_perc = 0.5;
    }
    result_arr[i].preempts = preempts;
    if (result_arr[i].capacity_perc < 0.001) {
      result_arr[i].capacity_perc = 0.001;
    }
    ++count;
    double delta = result_arr[i].capacity_perc_ema - mean;
    mean += delta / count;
    double delta2 = result_arr[i].capacity_perc_ema - mean;
    M2 += delta * delta2;

    if (!vtop_banlist[i] && (result_arr[i].capacity_perc > straggler_cutoff)) {
      total_capacity += result_arr[i].capacity_perc_ema * 1024;
      total_countable += 1;
    }
    if (profiler_iter % heavy_profile_interval == 0) {
      double perf_use = thread_arg[i]->user_time;
      result_arr[i].capacity_adj = (1 / perf_use) * data_end[i].raw_compute;
      if (result_arr[i].capacity_adj > largest_capacity_adj) {
        largest_capacity_adj = result_arr[i].capacity_adj;
      }
    }
    if (preempts == 0) {
      result_arr[i].latency = 0;
    } else {
      result_arr[i].latency = stolen_pass / preempts;
    }
    result_arr[i].max_latency = data_end[i].max_latency;
    add_to_history(result_arr[i].capacity_perc_hist,
                   result_arr[i].capacity_perc);
    add_to_history(result_arr[i].latency_hist, result_arr[i].latency);
    add_to_history(result_arr[i].preempts_hist, result_arr[i].preempts);
    result_arr[i].latency_ema =
        calculate_ema(decay_length, result_arr[i].latency_ema_a,
                      result_arr[i].latency_ema, result_arr[i].latency);
    result_arr[i].capacity_perc_ema = calculate_ema(
        decay_length, result_arr[i].capacity_perc_ema_a,
        result_arr[i].capacity_perc_ema, result_arr[i].capacity_perc);
    result_arr[i].capacity_perc_stddev =
        calculate_std_dev(result_arr[i].capacity_perc_hist);
  };

  if (profiler_iter % heavy_profile_interval == 0) {
    process_raw_capacity(result_arr);
    for (int i = 0; i < numthreads; i++) {
      add_to_history(result_arr[i].capacity_adj_hist,
                     result_arr[i].capacity_adj);
      result_arr[i].capacity_adj_stddev =
          calculate_std_dev(result_arr[i].capacity_adj_hist);
      if (result_arr[i].capacity_adj_stddev > 0.1) {
        decay_heavy = 0;
      }
    }
    bool getvtopChanged = checkAndUpdateVtopStatus();
    if (decay_heavy && !getvtopChanged) {
      heavy_profile_interval = round(heavy_profile_interval * 1.6);
    } else {
      heavy_profile_interval = base_heavy_profiling;
    }
  }
  double variance = M2 / (count - 1);
  if (variance > 0.1 && total_countable > 0) {
    average_capacity = (int)(total_capacity / total_countable);
  } else {
    average_capacity = 0;
  }
}

void print_result(int cpunum, vector<profiled_data> &result,
                  vector<thread_args *> thread_arg) {
  for (int i = 0; i < cpunum; i++) {
    cout << "CPU:" << i << " TID:" << thread_arg[i]->tid << endl;
    cout << "Capacity Perc:" << result[i].capacity_perc
         << ":Latency:" << result[i].latency
         << ":Preempts:" << result[i].preempts
         << ":Capacity Raw:" << result[i].capacity_adj << endl;
    cout << ":Cperc stddev:" << result[i].capacity_perc_stddev
         << ":Max latency:" << result[i].max_latency;
    cout << ":Cperc ema: " << result[i].capacity_perc_ema
         << ":Latency EMA:" << result[i].latency_ema << endl
         << endl;
  }
  auto now = chrono::system_clock::now();
  auto ms =
      chrono::duration_cast<chrono::milliseconds>(now.time_since_epoch()) %
      1000;
  auto timer = chrono::system_clock::to_time_t(now);

  tm bt = *localtime(&timer);

  cout << "hardtimestamp: "
       << (bt.tm_min * 60000 + bt.tm_sec * 1000 + ms.count()) << endl;
  cout << "--------------" << endl;
}

/*
 * Publish to /proc/ivh_cap_write, which lands in
 * rq->ivh_uc_capacity -- the same field and the same ivh_cap_source=3
 * selector the in-kernel estimator writes, so the BPF side and the ivh_cfg
 * map are untouched. The scheduler still never sees this number:
 * rq->cpu_capacity is NOT written, so CFS load balancing is unaffected.
 *
 * vCapacity's other three sinks (vav_capacity_write, vlatency_write,
 * vact_write) are not used: they are vsched_module interfaces that do not
 * exist on this kernel, and the active-time EWMA they feed is computed
 * in-kernel by ivh_vact_tick(), at the event rather than sampled through
 * procfs at ~1Hz over a signal that changes at ~148Hz.
 *
 * Payload format is the same as vCapacity's give_to_kernel():
 * "v0;v1;...;vN;" on the 1024 scale; only the path differs.
 */
void give_to_kernel(int cpunum, vector<profiled_data> &result_arr) {
  string capacity_res;
  for (int i = 0; i < cpunum; i++) {
    int v = (int)round(result_arr[i].capacity_perc_ema * 1024);
    if (v < 1) v = 1;
    if (v > 1024) v = 1024;   /* kernel rejects the whole line otherwise */
    capacity_res += __cxx11::to_string(v) + ";";
  }
  fstream write_file;
  write_file.open("/proc/ivh_cap_write", ios::out);
  if (!write_file.is_open()) {
    cerr << "vcap: cannot open /proc/ivh_cap_write -- needs the patched "
            "guest kernel\n";
    return;
  }
  write_file << capacity_res;
  write_file.close();
}

void wait_for_workers() {
  pthread_mutex_lock(&heav_prof_mut);
  while (heav_ready != (num_threads - banned_amount)) {
    pthread_cond_wait(&heav_prof_cond, &heav_prof_mut);
  }
  pthread_mutex_unlock(&heav_prof_mut);
  heav_ready = 0;
}

void ban_vcpus(vector<profiled_data> &data_arr) {
  // cpuset controller cannot be enabled in root subtree_control while systemd
  // child cgroups exist, so user.slice/system.slice cpuset.cpus writes are
  // skipped.  Topology-based banning is handled by vtopology via banlist files.
  (void)data_arr;
}

void updateVectorFromBanlist(string fileLocation) {
  ifstream file(fileLocation);

  if (!file) {
    cerr << "Banlist not found" << endl;
    return;
  }

  // Set all elements of vtop_banned to 0
  fill(vtop_banlist.begin(), vtop_banlist.end(), 0);
  banned_amount = 0;
  string line;
  while (getline(file, line)) {
    istringstream iss(line);
    string item;
    while (getline(iss, item, ',')) {
      // Remove leading/trailing whitespace from the item
      item.erase(0, item.find_first_not_of("\t"));
      item.erase(item.find_last_not_of(" \t") + 1);

      // Convert the item to an integer and update the vector
      try {
        int index = stoi(item);
        if (index >= 0 && (size_t)index < vtop_banlist.size()) {
          vtop_banlist[index] = 1;
        }
      } catch (const invalid_argument &e) {
        // Skip invalid integers
        continue;
      }
    }
  }
  file.close();
}

void disable_straggler_cpus(vector<profiled_data> &result_arr) {
  string banlist = "";

  for (int z = 0; z < (int)result_arr.size(); z++) {
    if (result_arr[z].capacity_perc_ema < straggler_cutoff) {
      banlist += to_string(z) + ",";
    }
  }

  if (!banlist.empty()) {
    banlist.pop_back(); // Remove the trailing comma
  }

  ofstream banlistFile(banlistPath / "vcap_strag.txt");
  if (banlistFile.is_open()) {
    banlistFile << banlist;
    banlistFile.close();
  } else {
    cout << "Unable to open banlist file" << endl;
  }
}

bool preemptive_leave(vector<raw_data> &data_begin,
                      vector<raw_data> &data_end) {
  int max_preempts = -2;
  bool maxed_capacity = true;
  int preempts = 0;
  bool total_maxed_capacity = false;

  for (int i = 0; i < num_threads; i++) {
    preempts = data_end[i].preempts - data_begin[i].preempts;
    if (preempts > max_preempts) {
      max_preempts = preempts;
    }
    maxed_capacity =
        ((data_end[i].steal_time - data_begin[i].steal_time) < 1000000);

    if (!maxed_capacity) {
      total_maxed_capacity = false;
    }

    if (preempts < 3 && !maxed_capacity && !vtop_banlist[i]) {
      return false;
    }
  }

  return (max_preempts > 7 || total_maxed_capacity);
}

void do_small_profile(vector<raw_data> &data_begin, vector<raw_data> &data_end,
                      vector<thread_args *> thread_arg) {
  while (true) {
    // wake up threads and broadcast
    pthread_cond_broadcast(&prof_cond);
    // endtime = chrono::high_resolution_clock::now() +
    // chrono::milliseconds(20);
    this_thread::sleep_for(chrono::milliseconds(10));
    get_cpu_gaps(num_threads, data_end);
    if (preemptive_leave(data_begin, data_end) ||
        chrono::high_resolution_clock::now() > endtime) {
      endtime = chrono::high_resolution_clock::now();
      break;
    }
  }
}

void do_profile(vector<raw_data> &data_end, vector<thread_args *> thread_arg) {
  std::vector<raw_data> data_begin(num_threads);
  std::vector<profiled_data> result_arr(num_threads);
  while (true) {
    // If the last interval was heavy, move the threads to low priority. If
    // interval is less then 2, obviously special workload.
    if (!(heavy_profile_interval < 2) &&
        ((profiler_iter - 1) % heavy_profile_interval == 0)) {
      for (int i = 0; i < num_threads; i++) {
        move_thread_to_low_prio(thread_arg[i]->tid);
      }
    }
    updateVectorFromBanlist(banlistPath / "vtop.txt");
    // sleep during sleep
    std::this_thread::sleep_for(std::chrono::milliseconds(sleep_length));

    // We want to set the endtime and get data immediately after the threads
    // have woken up in order to minimize innacuracy, this is to keep threads
    // waiting
    // Provisional deadline for the workers.  The broadcast below releases
    // them straight into `while (now() < endtime) addition_calculator++`, so
    // whatever is in `endtime` at that moment is what they burn CPU against
    // until the real deadline is published further down.  An effectively
    // unbounded provisional deadline would leave all N workers spinning at
    // 100% for any delay between the broadcast and the real deadline, so
    // keep it finite and only a small multiple of the intended window, so a
    // stalled main thread costs a bounded overshoot instead of a runaway.
    endtime = chrono::high_resolution_clock::now() +
              std::chrono::milliseconds(profile_time * 4);

    // this is for the heavy profile period
    awake_workers_flag = false;

    // wake up threads and broadcast
    initialized = 1;
    pthread_cond_broadcast(&prof_cond);

    // if it's a heavy profile period wait for the workers to wake up
    if ((profiler_iter) % heavy_profile_interval == 0) {
      wait_for_workers();
      // Publish the real deadline *before* releasing the workers, so they
      // never spin against the provisional one.  wait_for_workers() is the
      // one place inside the release window that can block for an
      // unbounded time (it waits for every worker to check in).
      endtime = chrono::high_resolution_clock::now() +
                std::chrono::milliseconds(profile_time);
      awake_workers_flag = true;
    }

    // set the endtime and get data
    endtime = chrono::high_resolution_clock::now() +
              std::chrono::milliseconds(profile_time);
    zero_raw(num_threads, data_begin);
    // TODO-sleep every x ms and wake up to see if it's now(potentially)try nano
    // sleep? (do some testing) Wait for processors to finish profiling

    // sleep during profiling
    if (optimization_enabled) {
      /* +10ms margin: the workers publish ga.window_c as the LAST thing
       * after their loop exits at `endtime`, and the coordinator wakes at
       * the same instant. Reading without the margin catches window_c
       * still zeroed from the burst start, which get_cpu_gaps() treats as
       * an invalid window and reports as fully available -- injecting
       * spurious 1024s straight into the EMA. */
      std::this_thread::sleep_for(
          std::chrono::milliseconds(profile_time + 10));
    } else {
      do_small_profile(data_begin, data_end, thread_arg);
    }
    // wait for everybody to finish reporting data
    if ((profiler_iter) % heavy_profile_interval == 0) {
      wait_for_workers();
    }
    get_cpu_gaps(num_threads, data_end);
    initialized = 0;
    // get actual profiling period
    double test =
        (profile_time * 1000000 +
         static_cast<double>(
             std::chrono::duration_cast<std::chrono::nanoseconds>(
                 std::chrono::high_resolution_clock::now().time_since_epoch())
                 .count()) -
         static_cast<double>(
             std::chrono::duration_cast<std::chrono::nanoseconds>(
                 endtime.time_since_epoch())
                 .count()));
    //  test = (profile_time * 1000000);
    get_finalized_data(num_threads, test, data_begin, data_end, result_arr,
                       thread_arg);
    give_to_kernel(num_threads, result_arr);
    // If the next interval is heavy, move the threads to high priority.
    if ((profiler_iter + 1) % heavy_profile_interval == 0) {
      for (int i = 0; i < num_threads; i++) {
        move_thread_to_high_prio(thread_arg[i]->tid);
      }
    }
    ban_vcpus(result_arr);
    disable_straggler_cpus(result_arr);
    profiler_iter++;
    if (verbose) {
      print_result(num_threads, result_arr, thread_arg);
    }
  }
}

vector<thread_args *> setup_threads(vector<pthread_t> &thread_array,
                                    vector<raw_data> &data_end) {
  cpu_set_t cpuset;
  vector<thread_args *> threads_arg(num_threads);
  // create all the threads and initilize mutex
  for (int i = 0; i < num_threads; i++) {
    struct thread_args *args = new struct thread_args;
    // init mutex
    // TODO:use pthread_mutex_init
    // decide which cores to bind cpus to
    CPU_ZERO(&cpuset);
    CPU_SET(i, &cpuset);
    // give an id and assign mutex to all threads
    args->id = i;
    args->mutex = PTHREAD_MUTEX_INITIALIZER;
    args->addition_calc = &(data_end[i].raw_compute);
    // set prio of thread to MIN
    // TODO-error handling for thread creation mistakes
    pthread_create(&thread_array[i], NULL, run_computation, (void *)args);
    pthread_setaffinity_np(thread_array[i], sizeof(cpu_set_t), &cpuset);
    threads_arg[i] = args;
  }
  // we need to make sure that all the threads have fetched the thread ID before
  // we go into whatever computation
  bool allset = true;
  while (true) {
    allset = true;
    for (int i = 0; i < num_threads; i++) {
      if (threads_arg[i]->tid == -1) {
        allset = false;
      }
    }
    if (allset) {
      break;
    }
    // The caller (main) is SCHED_RR at max priority by this point, while every
    // worker has just put *itself* in SCHED_IDLE.  Spinning here without
    // yielding is a straight priority inversion: a worker pinned to the CPU
    // this loop is running on cannot make progress to publish its tid, and the
    // loop only breaks once RT throttling lets it in.  Sleep instead of spin.
    std::this_thread::sleep_for(std::chrono::microseconds(200));
  }

  return threads_arg;
}

int main(int argc, char *argv[]) {
  int num_cpus =
      sysconf(_SC_NPROCESSORS_ONLN); // Get the number of online processors
  vtop_banlist.resize(num_cpus, 0);
  g_gaps.resize(num_cpus);
  read_tsc_khz();     /* tsc_khz from the kernel, never hardcoded */
  // the threads need to be moved to root level cgroup before they can be
  // distributed to high/low cgroup
  move_current_thread();
  // Setting up arguments
  const vector<string_view> args(argv, argv + argc);
  set_arguments(args);

  vector<pthread_t> thread_array(num_threads);
  // note that this needs to be here because the computations and the main
  // thread need to communicate with each other
  vector<raw_data> data_end(num_threads);

  vector<thread_args *> threads_arg = setup_threads(thread_array, data_end);
  move_thread_to_high_prio(syscall(SYS_gettid));

  do_profile(data_end, threads_arg);

  // TODO-Close or start on command;
  // join the threads
  for (int i = 0; i < num_threads; i++) {
    pthread_join(thread_array[i], NULL);
  }
  printf("Process Finished");
  return 0;
}

int get_profile_time(int cpunum) {
  ifstream f("/proc/stat");
  string s;
  for (int i = 0; i <= cpunum; i++) {
    getline(f, s);
  }
  unsigned n;
  string l;
  if (istringstream(s) >> l >> n >> n >> n) {
    return (n);
  }
  return 0;
}

u64 timespec_diff_to_ns(struct timespec *start, struct timespec *end) {
  u64 start_ns = start->tv_sec * 1000000000LL + start->tv_nsec;
  u64 end_ns = end->tv_sec * 1000000000LL + end->tv_nsec;
  return end_ns - start_ns;
}

void alert_main_thread() {
  pthread_mutex_lock(&heav_prof_mut);
  heav_ready += 1;
  pthread_mutex_unlock(&heav_prof_mut);
  pthread_cond_signal(&heav_prof_cond);
}

void *run_computation(void *arg) {
  // TODO-Learn how to use kernel shark to visualize whole process
  struct thread_args *args = (struct thread_args *)arg;
  move_thread_to_low_prio(syscall(SYS_gettid));
  args->tid = syscall(SYS_gettid);
  while (true) {
    stick_this_thread_to_core(args->id);
    struct timespec start, end, lstart, lend;
    // here to avoid a race condition
    bool heavy_interval = false;
    pthread_mutex_lock(&args->mutex);
    while (!initialized) {
      pthread_cond_wait(&prof_cond, &args->mutex);
    }
    pthread_mutex_unlock(&args->mutex);
    int addition_calculator = 0;
    if (profiler_iter % heavy_profile_interval == 0) {
      alert_main_thread();
      while (!awake_workers_flag) {
      }
      clock_gettime(CLOCK_MONOTONIC_RAW, &lstart);
      clock_gettime(CLOCK_THREAD_CPUTIME_ID, &start);
      heavy_interval = true;
    }
    if (vtop_banlist[args->id] == 0) {
      /*
       * TSC-gap measurement burst. Same shape as vCapacity's spin (run
       * until `endtime`, which the coordinator publishes), but every
       * iteration timestamps with __rdtscp and books the gap since the
       * previous iteration. The loop body is otherwise as tight as vCapacity's,
       * so the sampling interval stays ~20-30ns and a host deschedule of
       * 100us+ is four orders of magnitude above the noise -- no aliasing,
       * unlike a 1kHz tick estimator against hundreds of preemptions/s.
       */
      gap_acct &ga = g_gaps[args->id];
      ga.window_c = ga.stolen_c = ga.subthr_c = ga.n_gaps = ga.migrated = 0;

      unsigned aux0 = 0, aux = 0;
      u64 thr_c = ns_to_cyc(gap_threshold_ns);
      pid_t me = (pid_t)syscall(SYS_gettid);

      if (worker_fifo)
        set_sched(me, SCHED_FIFO, 1);

      u64 t0 = __rdtscp(&aux0);
      u64 prev = t0;
      /* CLOCK_MONOTONIC bounds the burst (scheduling only -- it is NEVER
       * differenced against the TSC to infer steal; same clock via vDSO). */
      while (chrono::high_resolution_clock::now() < endtime) {
        u64 now = __rdtscp(&aux);
        u64 d = now - prev;
        if (d >= thr_c) {
          ga.stolen_c += d;
          ga.n_gaps++;
        } else {
          ga.subthr_c += d;
        }
        prev = now;
        addition_calculator += 1;
      }
      ga.window_c = prev - t0;
      if (aux != aux0)
        ga.migrated = 1;   /* spliced two CPUs' timelines: window invalid */

      if (worker_fifo)
        set_sched(me, SCHED_IDLE, 0);
    } else {
      this_thread::sleep_for(chrono::milliseconds(profile_time));
    }
    *args->addition_calc = addition_calculator;
    if (heavy_interval) {
      clock_gettime(CLOCK_THREAD_CPUTIME_ID, &end);
      clock_gettime(CLOCK_MONOTONIC_RAW, &lend);

      double test = static_cast<double>(timespec_diff_to_ns(&start, &end)) /
                    static_cast<double>(timespec_diff_to_ns(&lstart, &lend));

      args->user_time = test;
      alert_main_thread();
    }
    initialized = 0;
  }
  return NULL;
}
