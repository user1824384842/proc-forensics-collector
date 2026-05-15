# proc-forensics-collector

A single Python script that sweeps the Linux `/proc` filesystem and produces a self-contained HTML report covering every live process on the machine.

The goal is simple: when you are investigating a system, you currently have to run `ps`, `lsof`, `cat /proc/[pid]/maps`, `cat /proc/[pid]/environ`, `ss`, `cat /proc/[pid]/status`, and a dozen other commands, switch between terminals, and mentally join everything together. This script does that physical labour for you. It reads every relevant file under `/proc` for every PID, decodes what needs decoding (hex IPs, capability bitmasks, socket inodes), and puts it all in one HTML page you can open in a browser and filter without running anything else.

It is intentionally not an intrusion detection tool. It does not score processes, flag "suspicious" activity, or make any decisions. It collects raw kernel data and presents it. The analyst reads it and draws conclusions.

---

## What it collects per process

**Identity (from `/proc/[pid]/status`, `loginuid`, `sessionid`, `task/`)**
- AUID (loginuid) — the immutable audit identity set at login, survives sudo and setuid
- Full UID and GID stacks: Real, Effective, Saved, Filesystem
- Capability bitmasks (CapEff, CapBnd, CapPrm, CapInh, CapAmb) decoded to human-readable names
- Signal masks (pending, blocked, ignored, caught)
- TracerPID (whether the process is under ptrace)
- Seccomp filter status, NoNewPrivs flag
- Thread list from `/proc/[pid]/task`
- OOM score, context switches, FDSize

**Resources (from `fd/`, `fdinfo/`, `ns/`, `io`, `limits`, `cgroup`, `mountinfo`)**
- Every open file descriptor — type, target path, flags, position — no limit on count
- Network sockets decoded: reads `/proc/net/tcp`, `tcp6`, `udp`, `udp6` and translates kernel hex into `local_IP:port -> remote_IP:port [STATE]`
- All namespace IDs (net, mnt, uts, pid, user, ipc) for container/isolation detection
- I/O accounting (bytes read/written, syscall counts)
- Resource limits (ulimit soft and hard for every resource)
- cgroup membership
- Mount namespace (first 30 entries of `/proc/[pid]/mountinfo`)
- CPU scheduling stats and cpuset

**Kernel state (from `stat`, `wchan`, `syscall`, `stack`, `smaps_rollup`, `statm`, `sched`)**
- wchan: the exact kernel function where the process is sleeping
- Current syscall number and arguments
- Kernel stack trace (requires root)
- Full parsed `/proc/[pid]/stat` fields (utime, stime, priority, nice, start time, etc.)
- `smaps_rollup`: aggregated memory accounting (RSS, PSS, shared, private, swap, etc.)
- `statm`: virtual/resident/shared/text/data page counts

**Memory (from `maps`, `environ`)**
- Every VMA entry: address range, permissions, offset, device, inode, path or label
- Permission tally: how many segments are r--p, r-xp, rw-p, rwxp, etc.
- Full environment block, null-delimiter decoded, with forensically significant keys highlighted (LD_PRELOAD, tokens, credentials, proxy settings, etc.)

---

## What the report gives you

One HTML file, no server, no dependencies. Open it in any browser.

**Filter bar** — all filters operate on pre-indexed data attributes, not text scanning:

| Category | Filters available |
|---|---|
| Identity | Free text (PID/name/exe/cmdline), AUID dropdown, Effective UID dropdown, Process state (R/S/D/T/Z), PPID exact match |
| Privilege | Root processes (euid=0), UID mismatch (setuid active), Kernel threads, User-space only, Has capabilities (CapBnd nonzero), CapEff nonzero, Under ptrace, Seccomp active, NoNewPrivs=1 |
| Network | Has any socket, TCP only, UDP only, Has ESTABLISHED connection, Has LISTEN socket, HTTP/HTTPS proxy env var set |
| Memory | Has RWX (rwxp) region, Minimum RWX region count, Minimum/maximum VMA count |
| Environment / Files | LD_PRELOAD set, Sensitive env var present, Minimum open FD count, High FD count (>100), exe path contains string, exe in suspicious path (/tmp, /dev/shm, etc.) |
| Container / Misc | In Docker cgroup, In Kubernetes cgroup, Many threads (>10), Minimum thread count, wchan contains string, cgroup contains string |
| Sort | PID asc/desc, Name, RSS, FD count, VMA count, Thread count |

**Per-process detail** — six tabs per PID:
1. Identity — kernel-managed fields (left column) vs process-visible fields (right column), capabilities, signal masks, thread list
2. Resources & FDs — namespaces, I/O accounting, ulimits, cgroup, full FD table with decoded socket tuples
3. Kernel State — wchan, current syscall, parsed stat fields, smaps_rollup, statm, kernel stack trace
4. Memory / VMAs — permission tally with bar chart, full VMA table with RWX rows highlighted
5. Environment — full env block, sensitive keys highlighted
6. Raw — raw `/proc/[pid]/stat` line, sched output, mountinfo

The page also flags inline alerts per process when: TracerPID is nonzero, RWX memory regions exist, LD_PRELOAD is set, or UID real != effective.

---

## Usage

```bash
# Full system sweep (root recommended for kernel stack traces and other users' environ)
sudo python3 proc_forensics_collector.py

# Specific PIDs only
sudo python3 proc_forensics_collector.py -p 1,892,4421

# Custom output path
sudo python3 proc_forensics_collector.py -o /tmp/investigation_2025-01-15.html

# Also write raw JSON (for SIEM ingestion or scripting)
sudo python3 proc_forensics_collector.py --json

# Skip environment block (useful on shared/multi-user machines)
sudo python3 proc_forensics_collector.py --no-env

# Skip VMA maps
sudo python3 proc_forensics_collector.py --no-maps

# Suppress progress output
sudo python3 proc_forensics_collector.py --quiet
```

Output is a single `.html` file. Open it with any browser:
```bash
firefox proc_report_*.html
xdg-open proc_report_*.html
```

If the file is owned by root after collection, fix it:
```bash
sudo chown $USER:$USER proc_report_*.html
```

---

## Requirements

- Python 3.6 or later
- Linux (reads `/proc` — does not work on macOS or Windows)
- Root is recommended but not required. Without root you get full data for your own processes and partial data for others (environ and FD targets may be permission-denied)

No third-party libraries. Standard library only.

---

## Output files

| File | Description |
|---|---|
| `proc_report_<timestamp>.html` | Self-contained HTML report, open in browser |
| `proc_report_<timestamp>.json` | Raw JSON of all collected data (`--json` flag) |

---

## What this replaces in a manual investigation

| Old workflow | This tool |
|---|---|
| `ps auxf` | Process list with state and cmdline |
| `cat /proc/[pid]/status` | Full identity, UID/GID stacks, capabilities, signals |
| `cat /proc/[pid]/loginuid` | AUID per process |
| `lsof -p [pid]` | Full FD table |
| `ss -tulnp` | Open sockets, decoded and linked to their process |
| `cat /proc/[pid]/maps` | VMA table per process |
| `cat /proc/[pid]/environ` | Environment block |
| `cat /proc/[pid]/wchan` | Kernel sleep function |
| `cat /proc/[pid]/stack` | Kernel stack trace |
| `cat /proc/[pid]/limits` | Resource limits |
| `cat /proc/net/tcp` | Network connections (decoded) |
| `ls -la /proc/[pid]/ns/` | Namespace IDs |
| Checking cgroups | `cat /proc/[pid]/cgroup` |

All of the above, for every process, in one file, filterable.

---

## What it does not do

- Does not make any judgement about whether a process is malicious
- Does not alert, score, or rank processes
- Does not modify any system state
- Does not require installation, does not run as a daemon, does not persist anything
- Does not connect to the network

It reads `/proc`. That is all.

---

## License

MIT
