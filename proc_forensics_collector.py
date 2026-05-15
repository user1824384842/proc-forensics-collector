#!/usr/bin/env python3
"""
proc_forensics_collector.py
───────────────────────────────────────────────────────────────────────────────
Raw Telemetry Collector — Linux /proc Forensic Aggregator
Version : 1.0.0
License : MIT

PURPOSE
  Non-interpretive sweep of /proc for every live PID.  No scoring, no
  heuristics, no verdicts.  This script is a forensic camera: it records
  exactly what the kernel exposes and nothing else.

OUTPUT
  A single self-contained HTML report (proc_report_<timestamp>.html) that
  renders a professional analyst dashboard in any modern browser — no server,
  no dependencies, no network required.

REQUIRES
  Python 3.6+  |  Run as root for full kernel telemetry (recommended).

USAGE
  sudo python3 proc_forensics_collector.py [options]

  -o / --output   Path for the HTML report   (default: ./proc_report_<ts>.html)
  -p / --pids     Comma-separated PID list   (default: all live PIDs)
  --no-env        Skip /proc/[pid]/environ   (useful on shared machines)
  --no-maps       Skip /proc/[pid]/maps full dump
  --json          Also write a raw .json alongside the HTML
  --quiet         Suppress progress output
"""

import os
import sys
import re
import json
import socket
import struct
import argparse
import datetime
import traceback
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# CONSTANTS
# ─────────────────────────────────────────────────────────────────────────────

VERSION = "1.0.0"
PROC    = Path("/proc")

CAP_NAMES = {
    0: "CAP_CHOWN", 1: "CAP_DAC_OVERRIDE", 2: "CAP_DAC_READ_SEARCH",
    3: "CAP_FOWNER", 4: "CAP_FSETID", 5: "CAP_KILL", 6: "CAP_SETGID",
    7: "CAP_SETUID", 8: "CAP_SETPCAP", 9: "CAP_LINUX_IMMUTABLE",
    10: "CAP_NET_BIND_SERVICE", 11: "CAP_NET_BROADCAST", 12: "CAP_NET_ADMIN",
    13: "CAP_NET_RAW", 14: "CAP_IPC_LOCK", 15: "CAP_IPC_OWNER",
    16: "CAP_SYS_MODULE", 17: "CAP_SYS_RAWIO", 18: "CAP_SYS_CHROOT",
    19: "CAP_SYS_PTRACE", 20: "CAP_SYS_PACCT", 21: "CAP_SYS_ADMIN",
    22: "CAP_SYS_BOOT", 23: "CAP_SYS_NICE", 24: "CAP_SYS_RESOURCE",
    25: "CAP_SYS_TIME", 26: "CAP_SYS_TTY_CONFIG", 27: "CAP_MKNOD",
    28: "CAP_LEASE", 29: "CAP_AUDIT_WRITE", 30: "CAP_AUDIT_CONTROL",
    31: "CAP_SETFCAP", 32: "CAP_MAC_OVERRIDE", 33: "CAP_MAC_ADMIN",
    34: "CAP_SYSLOG", 35: "CAP_WAKE_ALARM", 36: "CAP_BLOCK_SUSPEND",
    37: "CAP_AUDIT_READ", 38: "CAP_PERFMON", 39: "CAP_BPF",
    40: "CAP_CHECKPOINT_RESTORE",
}

# ─────────────────────────────────────────────────────────────────────────────
# LOW-LEVEL HELPERS
# ─────────────────────────────────────────────────────────────────────────────

def _read(path, binary=False):
    """Silent read; returns None on any error."""
    try:
        mode = "rb" if binary else "r"
        with open(path, mode, errors="replace") as f:
            return f.read()
    except Exception:
        return None

def _readlines(path):
    d = _read(path)
    return d.splitlines() if d else []

def _read_symlink(path):
    try:
        return os.readlink(path)
    except Exception:
        return None

def _hex_ip(hex_str):
    """Convert kernel hex IP (little-endian) → dotted-decimal."""
    try:
        packed = struct.pack("<I", int(hex_str, 16))
        return socket.inet_ntoa(packed)
    except Exception:
        return hex_str

def _hex_port(hex_str):
    try:
        return int(hex_str, 16)
    except Exception:
        return hex_str

def _decode_caps(bitmask_hex):
    """Return list of capability names set in the hex bitmask."""
    try:
        bits = int(bitmask_hex, 16)
    except Exception:
        return []
    names = []
    for bit, name in CAP_NAMES.items():
        if bits & (1 << bit):
            names.append(name)
    return names

def _parse_uid_line(line):
    """Parse 'Uid:\t1000\t1000\t1000\t1000' → dict."""
    parts = line.split()
    if len(parts) == 5:
        return {"real": parts[1], "effective": parts[2],
                "saved": parts[3], "fs": parts[4]}
    return {}

def _parse_gid_line(line):
    return _parse_uid_line(line)

# ─────────────────────────────────────────────────────────────────────────────
# NETWORK SOCKET TABLE (global, built once)
# ─────────────────────────────────────────────────────────────────────────────

def build_socket_table():
    """
    Parse /proc/net/tcp, tcp6, udp, udp6 into a dict keyed by inode.
    Returns { inode_str : { proto, local_addr, local_port,
                             remote_addr, remote_port, state } }
    """
    STATE_MAP = {
        "01":"ESTABLISHED","02":"SYN_SENT","03":"SYN_RECV","04":"FIN_WAIT1",
        "05":"FIN_WAIT2","06":"TIME_WAIT","07":"CLOSE","08":"CLOSE_WAIT",
        "09":"LAST_ACK","0A":"LISTEN","0B":"CLOSING","0C":"NEW_SYN_RECV",
    }
    table = {}

    def _parse_net_file(path, proto, ipv6=False):
        for line in _readlines(path)[1:]:            # skip header
            parts = line.split()
            if len(parts) < 10:
                continue
            local_raw, remote_raw = parts[1], parts[2]
            state_hex = parts[3].upper()
            inode     = parts[9]

            if ipv6:
                # ipv6: 32-char hex → 4 little-endian uint32s → expand
                def parse6(s):
                    try:
                        raw = bytes.fromhex(s)
                        # kernel stores as 4 LE uint32 words
                        words = struct.unpack("<IIII", raw)
                        expanded = struct.pack(">IIII", *words)
                        return socket.inet_ntop(socket.AF_INET6, expanded)
                    except Exception:
                        return s
                la, lp = local_raw.split(":")
                ra, rp = remote_raw.split(":")
                local_addr  = parse6(la)
                remote_addr = parse6(ra)
            else:
                la, lp = local_raw.split(":")
                ra, rp = remote_raw.split(":")
                local_addr  = _hex_ip(la)
                remote_addr = _hex_ip(ra)

            table[inode] = {
                "proto":       proto,
                "local_addr":  local_addr,
                "local_port":  _hex_port(lp),
                "remote_addr": remote_addr,
                "remote_port": _hex_port(rp),
                "state":       STATE_MAP.get(state_hex, state_hex),
            }

    _parse_net_file("/proc/net/tcp",  "TCP")
    _parse_net_file("/proc/net/tcp6", "TCP6", ipv6=True)
    _parse_net_file("/proc/net/udp",  "UDP")
    _parse_net_file("/proc/net/udp6", "UDP6", ipv6=True)
    return table

# ─────────────────────────────────────────────────────────────────────────────
# PER-PROCESS COLLECTORS
# ─────────────────────────────────────────────────────────────────────────────

def collect_identity(pid_path):
    """
    PILLAR 1 — Genealogy & Accountability
    Sources: /proc/[pid]/status, /proc/[pid]/loginuid, /proc/[pid]/task
    """
    data = {}

    # ── status file (single authoritative source for most identity fields) ──
    status_raw = _read(pid_path / "status") or ""
    status = {}
    for line in status_raw.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            status[k.strip()] = v.strip()

    data["name"]           = status.get("Name", "")
    data["state"]          = status.get("State", "")
    data["tgid"]           = status.get("Tgid", "")
    data["pid"]            = status.get("Pid", "")
    data["ppid"]           = status.get("PPid", "")
    data["tracer_pid"]     = status.get("TracerPid", "0")
    data["uid"]            = _parse_uid_line("Uid:\t" + status.get("Uid","0\t0\t0\t0"))
    data["gid"]            = _parse_gid_line("Gid:\t" + status.get("Gid","0\t0\t0\t0"))
    data["fdsize"]         = status.get("FDSize", "")
    data["vm_peak_kb"]     = status.get("VmPeak", "")
    data["vm_rss_kb"]      = status.get("VmRSS", "")
    data["vm_size_kb"]     = status.get("VmSize", "")
    data["threads"]        = status.get("Threads", "")
    data["sig_pending"]    = status.get("SigPnd", "")
    data["sig_blocked"]    = status.get("SigBlk", "")
    data["sig_ignored"]    = status.get("SigIgn", "")
    data["sig_caught"]     = status.get("SigCgt", "")
    data["cap_inh"]        = status.get("CapInh", "0")
    data["cap_prm"]        = status.get("CapPrm", "0")
    data["cap_eff"]        = status.get("CapEff", "0")
    data["cap_bnd"]        = status.get("CapBnd", "0")
    data["cap_amb"]        = status.get("CapAmb", "0")
    data["no_new_privs"]   = status.get("NoNewPrivs", "")
    data["seccomp"]        = status.get("Seccomp", "")
    data["voluntary_ctxt_switches"]    = status.get("voluntary_ctxt_switches", "")
    data["nonvoluntary_ctxt_switches"] = status.get("nonvoluntary_ctxt_switches", "")

    # Decoded capability sets
    data["cap_eff_decoded"] = _decode_caps(data["cap_eff"])
    data["cap_bnd_decoded"] = _decode_caps(data["cap_bnd"])

    # ── loginuid (AUID) — immutable audit identity ──
    data["auid"] = (_read(pid_path / "loginuid") or "").strip()

    # ── sessionid ──
    data["sessionid"] = (_read(pid_path / "sessionid") or "").strip()

    # ── cmdline ──
    raw_cmd = _read(pid_path / "cmdline", binary=True) or b""
    data["cmdline"] = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()

    # ── exe symlink ──
    data["exe"] = _read_symlink(pid_path / "exe") or ""

    # ── cwd symlink ──
    data["cwd"] = _read_symlink(pid_path / "cwd") or ""

    # ── root symlink (chroot detection) ──
    data["root"] = _read_symlink(pid_path / "root") or ""

    # ── thread list ──
    task_dir = pid_path / "task"
    try:
        data["thread_ids"] = [t for t in os.listdir(task_dir) if t.isdigit()]
    except Exception:
        data["thread_ids"] = []

    # ── oom score ──
    data["oom_score"]     = (_read(pid_path / "oom_score") or "").strip()
    data["oom_score_adj"] = (_read(pid_path / "oom_score_adj") or "").strip()

    # ── autogroup ──
    data["autogroup"] = (_read(pid_path / "autogroup") or "").strip()

    return data


def collect_resources(pid_path, socket_table):
    """
    PILLAR 2 — Resource Resolution
    Sources: /proc/[pid]/fd/*, /proc/[pid]/fdinfo/*, /proc/[pid]/net/,
             /proc/[pid]/ns/*, /proc/[pid]/io, /proc/[pid]/limits
    """
    data = {}

    # ── File Descriptors — full dump, no limit ──
    fd_dir = pid_path / "fd"
    fds = []
    try:
        for fd_name in sorted(os.listdir(fd_dir), key=lambda x: int(x) if x.isdigit() else 0):
            fd_path = fd_dir / fd_name
            target  = _read_symlink(fd_path) or ""
            fdinfo  = _read(pid_path / "fdinfo" / fd_name) or ""
            fd_type = "FILE"
            if target.startswith("socket:"):
                fd_type = "SOCKET"
            elif target.startswith("pipe:"):
                fd_type = "PIPE"
            elif target.startswith("anon_inode:"):
                fd_type = "ANON_INODE"
            elif target.startswith("/dev/"):
                fd_type = "CHARDEV"
            elif not target.startswith("/"):
                fd_type = "OTHER"

            # For sockets, resolve to network tuple
            socket_info = None
            if fd_type == "SOCKET":
                m = re.search(r"\[(\d+)\]", target)
                if m:
                    inode = m.group(1)
                    socket_info = socket_table.get(inode)

            # Parse fdinfo flags
            flags_raw = ""
            pos_raw   = ""
            for line in fdinfo.splitlines():
                if line.startswith("flags:"):
                    flags_raw = line.split(":",1)[1].strip()
                elif line.startswith("pos:"):
                    pos_raw = line.split(":",1)[1].strip()

            fds.append({
                "fd":          fd_name,
                "type":        fd_type,
                "target":      target,
                "flags":       flags_raw,
                "pos":         pos_raw,
                "socket_info": socket_info,
            })
    except PermissionError:
        fds = [{"fd": "?", "type": "PERMISSION_DENIED", "target": "",
                "flags": "", "pos": "", "socket_info": None}]
    except Exception as e:
        fds = [{"fd": "?", "type": f"ERROR: {e}", "target": "",
                "flags": "", "pos": "", "socket_info": None}]

    data["fds"]    = fds
    data["fd_count"] = len([f for f in fds if f["fd"] != "?"])

    # ── Namespaces ──
    ns_dir = pid_path / "ns"
    namespaces = {}
    try:
        for ns_name in os.listdir(ns_dir):
            target = _read_symlink(ns_dir / ns_name) or ""
            namespaces[ns_name] = target
    except Exception:
        pass
    data["namespaces"] = namespaces

    # ── I/O accounting ──
    io_raw = _read(pid_path / "io") or ""
    io = {}
    for line in io_raw.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            io[k.strip()] = v.strip()
    data["io"] = io

    # ── Limits ──
    limits_raw = _readlines(pid_path / "limits")
    limits = []
    for line in limits_raw[1:]:   # skip header
        parts = line.split()
        if len(parts) >= 3:
            limits.append({
                "resource": " ".join(parts[:-2]),
                "soft":     parts[-2],
                "hard":     parts[-1],
            })
    data["limits"] = limits

    # ── Scheduling / CPU affinity ──
    data["sched"]    = _read(pid_path / "sched") or ""
    data["schedstat"]= (_read(pid_path / "schedstat") or "").strip()
    data["cpuset"]   = (_read(pid_path / "cpuset") or "").strip()

    # ── cgroup ──
    data["cgroup"] = _readlines(pid_path / "cgroup")

    # ── Mount namespace info ──
    data["mountinfo"] = _readlines(pid_path / "mountinfo")

    return data


def collect_kernel_state(pid_path):
    """
    PILLAR 3 — Behavioral State (Kernel Pillar)
    Sources: /proc/[pid]/stat, /proc/[pid]/wchan, /proc/[pid]/syscall,
             /proc/[pid]/stack, /proc/[pid]/smaps_rollup
    """
    data = {}

    # ── stat (raw kernel process accounting) ──
    stat_raw = (_read(pid_path / "stat") or "").strip()
    data["stat_raw"] = stat_raw
    # Parse known fields from stat (comm can contain spaces, use regex)
    stat_fields = {}
    m = re.match(r"(\d+) \((.+)\) (.+)", stat_raw)
    if m:
        rest = m.group(3).split()
        stat_fields = {
            "pid":   m.group(1),
            "comm":  m.group(2),
            "state": rest[0] if len(rest) > 0 else "",
            "ppid":  rest[1] if len(rest) > 1 else "",
            "pgrp":  rest[2] if len(rest) > 2 else "",
            "session": rest[3] if len(rest) > 3 else "",
            "tty_nr":  rest[4] if len(rest) > 4 else "",
            "utime":   rest[11] if len(rest) > 11 else "",
            "stime":   rest[12] if len(rest) > 12 else "",
            "cutime":  rest[13] if len(rest) > 13 else "",
            "cstime":  rest[14] if len(rest) > 14 else "",
            "priority":rest[15] if len(rest) > 15 else "",
            "nice":    rest[16] if len(rest) > 16 else "",
            "num_threads": rest[17] if len(rest) > 17 else "",
            "starttime":   rest[19] if len(rest) > 19 else "",
            "vsize":       rest[20] if len(rest) > 20 else "",
            "rss":         rest[21] if len(rest) > 21 else "",
            "policy":      rest[38] if len(rest) > 38 else "",
        }
    data["stat_parsed"] = stat_fields

    # ── wchan — kernel function where sleeping ──
    data["wchan"] = (_read(pid_path / "wchan") or "").strip()

    # ── syscall — current/last syscall number + args ──
    data["syscall"] = (_read(pid_path / "syscall") or "").strip()

    # ── stack — kernel stack trace (requires ptrace or root) ──
    data["stack"] = _readlines(pid_path / "stack")

    # ── smaps_rollup — aggregated memory stats ──
    smaps_raw = _read(pid_path / "smaps_rollup") or ""
    smaps = {}
    for line in smaps_raw.splitlines():
        if ":" in line:
            k, _, v = line.partition(":")
            smaps[k.strip()] = v.strip()
    data["smaps_rollup"] = smaps

    # ── statm — short memory summary (pages) ──
    statm = (_read(pid_path / "statm") or "").strip().split()
    if len(statm) >= 7:
        data["statm"] = {
            "size": statm[0], "resident": statm[1], "shared": statm[2],
            "text": statm[3], "lib": statm[4], "data": statm[5], "dt": statm[6],
        }
    else:
        data["statm"] = {}

    # ── timerslack ──
    data["timerslack_ns"] = (_read(pid_path / "timerslack_ns") or "").strip()

    return data


def collect_memory(pid_path, include_maps=True):
    """
    PILLAR 4 — Memory & Environment
    Sources: /proc/[pid]/environ, /proc/[pid]/maps, /proc/[pid]/smaps
    """
    data = {}

    # ── Environment block — null-delimited ──
    env_raw = _read(pid_path / "environ", binary=True) or b""
    env_vars = {}
    for item in env_raw.split(b"\x00"):
        item = item.decode("utf-8", errors="replace").strip()
        if "=" in item:
            k, _, v = item.partition("=")
            env_vars[k] = v
        elif item:
            env_vars[item] = ""
    data["environ"] = env_vars
    data["environ_count"] = len(env_vars)

    # ── VMA maps — full dump ──
    if include_maps:
        maps_lines = _readlines(pid_path / "maps")
        maps = []
        perm_tally = {"r--p": 0, "rw-p": 0, "r-xp": 0, "rwxp": 0,
                      "---p": 0, "other": 0}
        for line in maps_lines:
            parts = line.split(None, 5)
            if len(parts) < 5:
                continue
            addr_range = parts[0]
            perms      = parts[1]
            offset     = parts[2]
            dev        = parts[3]
            inode      = parts[4]
            pathname   = parts[5].strip() if len(parts) > 5 else ""

            vma_type = "anonymous"
            if pathname.startswith("["):
                vma_type = "special"   # [stack], [heap], [vvar], [vsyscall]
            elif pathname:
                vma_type = "file"

            maps.append({
                "addr":     addr_range,
                "perms":    perms,
                "offset":   offset,
                "dev":      dev,
                "inode":    inode,
                "pathname": pathname,
                "type":     vma_type,
            })

            if perms in perm_tally:
                perm_tally[perms] += 1
            else:
                perm_tally["other"] += 1

        data["maps"]        = maps
        data["maps_count"]  = len(maps)
        data["perm_tally"]  = perm_tally
    else:
        data["maps"]       = []
        data["maps_count"] = -1
        data["perm_tally"] = {}

    return data


# ─────────────────────────────────────────────────────────────────────────────
# MAIN COLLECTOR
# ─────────────────────────────────────────────────────────────────────────────

def collect_pid(pid, socket_table, args):
    pid_path = PROC / str(pid)
    if not pid_path.exists():
        return None

    record = {"pid": pid, "collection_ts": datetime.datetime.utcnow().isoformat() + "Z"}

    try:
        record["identity"]     = collect_identity(pid_path)
        record["resources"]    = collect_resources(pid_path, socket_table)
        record["kernel_state"] = collect_kernel_state(pid_path)
        record["memory"]       = collect_memory(pid_path, include_maps=not args.no_maps)
        record["error"]        = None
    except Exception:
        record["error"] = traceback.format_exc()

    return record


def get_all_pids():
    pids = []
    for entry in os.listdir(PROC):
        if entry.isdigit():
            pids.append(int(entry))
    return sorted(pids)


# ─────────────────────────────────────────────────────────────────────────────
# HTML REPORT GENERATOR
# ─────────────────────────────────────────────────────────────────────────────

def cap_badge(cap_list):
    if not cap_list:
        return ""
    return " ".join(f'<span class="cap-badge">{c}</span>' for c in cap_list)

def env_rows(env_dict):
    SENSITIVE = {"LD_PRELOAD","LD_LIBRARY_PATH","PATH","PYTHONPATH",
                 "RUBY_OPT","NODE_OPTIONS","JAVA_TOOL_OPTIONS",
                 "http_proxy","https_proxy","HTTP_PROXY","HTTPS_PROXY",
                 "AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY","GITHUB_TOKEN",
                 "API_KEY","PASSWORD","SECRET","TOKEN","KEY","PASS"}
    rows = []
    for k, v in sorted(env_dict.items()):
        sensitive = any(s.lower() in k.lower() for s in SENSITIVE)
        cls = ' class="env-sensitive"' if sensitive else ""
        rows.append(f'<tr{cls}><td class="env-key">{esc(k)}</td>'
                    f'<td class="env-val">{esc(v)}</td></tr>')
    return "\n".join(rows)

def fd_rows(fds, limit=None):
    rows = []
    for fd in (fds[:limit] if limit else fds):
        si  = fd.get("socket_info")
        net = ""
        if si:
            net = (f'<span class="net-tuple">'
                   f'{si["proto"]} '
                   f'{si["local_addr"]}:{si["local_port"]} → '
                   f'{si["remote_addr"]}:{si["remote_port"]} '
                   f'<em>{si["state"]}</em></span>')
        type_cls = {
            "SOCKET":     "fd-socket",
            "PIPE":       "fd-pipe",
            "CHARDEV":    "fd-dev",
            "ANON_INODE": "fd-anon",
            "FILE":       "fd-file",
        }.get(fd["type"], "fd-other")
        rows.append(
            f'<tr>'
            f'<td class="mono">{esc(fd["fd"])}</td>'
            f'<td><span class="fd-badge {type_cls}">{esc(fd["type"])}</span></td>'
            f'<td class="mono small">{esc(fd["target"])} {net}</td>'
            f'<td class="mono small">{esc(fd.get("flags",""))}</td>'
            f'</tr>'
        )
    return "\n".join(rows)

def vma_rows(maps, limit=200):
    DANGER_PERMS = {"rwxp", "rwx-"}
    rows = []
    for m in maps[:limit]:
        p = m["perms"]
        danger = "vma-danger" if p in DANGER_PERMS else ""
        rows.append(
            f'<tr class="{danger}">'
            f'<td class="mono small">{esc(m["addr"])}</td>'
            f'<td class="mono perm-cell">{esc(p)}</td>'
            f'<td class="mono small">{esc(m["offset"])}</td>'
            f'<td class="small">{esc(m["type"])}</td>'
            f'<td class="mono small path-cell">{esc(m["pathname"])}</td>'
            f'</tr>'
        )
    if len(maps) > limit:
        rows.append(f'<tr><td colspan="5" class="truncated-note">'
                    f'… {len(maps)-limit} more VMAs omitted for display. '
                    f'Full data available in JSON export.</td></tr>')
    return "\n".join(rows)

def ns_rows(namespaces):
    rows = []
    for k, v in sorted(namespaces.items()):
        rows.append(f'<tr><td class="mono">{esc(k)}</td>'
                    f'<td class="mono small">{esc(v)}</td></tr>')
    return "\n".join(rows)

def limit_rows(limits):
    rows = []
    for lim in limits:
        rows.append(f'<tr><td>{esc(lim["resource"])}</td>'
                    f'<td class="mono">{esc(lim["soft"])}</td>'
                    f'<td class="mono">{esc(lim["hard"])}</td></tr>')
    return "\n".join(rows)

def io_rows(io):
    rows = []
    for k, v in io.items():
        rows.append(f'<tr><td>{esc(k)}</td><td class="mono">{esc(v)}</td></tr>')
    return "\n".join(rows)

def stack_html(stack):
    if not stack:
        return '<span class="muted">not available (requires root)</span>'
    return "\n".join(f'<div class="stack-frame">{esc(s)}</div>' for s in stack)

def esc(s):
    return (str(s)
            .replace("&","&amp;").replace("<","&lt;")
            .replace(">","&gt;").replace('"',"&quot;"))

def perm_tally_bars(tally):
    total = max(sum(tally.values()), 1)
    order = ["r--p","r-xp","rw-p","rwxp","---p","other"]
    colors = {"r--p":"#4a9eff","r-xp":"#a78bfa","rw-p":"#34d399",
              "rwxp":"#f87171","---p":"#6b7280","other":"#fbbf24"}
    html = []
    for k in order:
        v = tally.get(k, 0)
        pct = v / total * 100
        danger = ' vma-bar-danger' if k == "rwxp" else ""
        html.append(
            f'<div class="perm-bar-row">'
            f'<span class="perm-label">{k}</span>'
            f'<div class="perm-bar-bg">'
            f'<div class="perm-bar{danger}" style="width:{pct:.1f}%;background:{colors[k]}"></div>'
            f'</div>'
            f'<span class="perm-count">{v}</span>'
            f'</div>'
        )
    return "\n".join(html)

def render_pid_section(rec):
    pid  = rec["pid"]
    iden = rec.get("identity", {})
    res  = rec.get("resources", {})
    ks   = rec.get("kernel_state", {})
    mem  = rec.get("memory", {})
    err  = rec.get("error")

    name    = esc(iden.get("name","?"))
    cmdline = esc(iden.get("cmdline",""))[:300]
    exe     = esc(iden.get("exe",""))
    state   = esc(iden.get("state",""))
    ppid    = esc(iden.get("ppid",""))
    auid    = esc(iden.get("auid",""))
    uid_map = iden.get("uid", {})
    gid_map = iden.get("gid", {})
    threads = esc(iden.get("threads",""))
    caps_eff= cap_badge(iden.get("cap_eff_decoded",[]))
    caps_bnd= cap_badge(iden.get("cap_bnd_decoded",[]))
    wchan   = esc(ks.get("wchan",""))
    syscall = esc(ks.get("syscall",""))
    smaps   = ks.get("smaps_rollup",{})
    fd_count= res.get("fd_count",0)
    env_count= mem.get("environ_count",0)
    maps_count= mem.get("maps_count",0)
    perm_tally= mem.get("perm_tally",{})
    cgroup  = "<br>".join(esc(c) for c in res.get("cgroup",[]))

    # Namespace comparison hint
    ns = res.get("namespaces",{})
    ns_net  = esc(ns.get("net",""))
    ns_mnt  = esc(ns.get("mnt",""))
    ns_uts  = esc(ns.get("uts",""))
    ns_pid  = esc(ns.get("pid",""))
    ns_user = esc(ns.get("user",""))

    uid_row = (f'R:{uid_map.get("real","")} '
               f'E:{uid_map.get("effective","")} '
               f'S:{uid_map.get("saved","")} '
               f'FS:{uid_map.get("fs","")}')
    gid_row = (f'R:{gid_map.get("real","")} '
               f'E:{gid_map.get("effective","")} '
               f'S:{gid_map.get("saved","")} '
               f'FS:{gid_map.get("fs","")}')

    error_html = ""
    if err:
        error_html = f'<div class="error-block"><pre>{esc(err)}</pre></div>'

    fd_html = fd_rows(res.get("fds",[]))
    vma_html= vma_rows(mem.get("maps",[]))
    env_html= env_rows(mem.get("environ",{}))
    ns_html = ns_rows(ns)
    lim_html= limit_rows(res.get("limits",[]))
    io_html = io_rows(res.get("io",{}))
    stk_html= stack_html(ks.get("stack",[]))
    perm_bars= perm_tally_bars(perm_tally)

    statm   = ks.get("statm",{})
    page_kb = 4
    rss_kb  = int(statm.get("resident","0") or 0) * page_kb
    shr_kb  = int(statm.get("shared","0") or 0) * page_kb

    tracer  = iden.get("tracer_pid","0")
    tracer_html = ""
    if tracer and tracer != "0":
        tracer_html = f'<div class="alert-row">⚠ PTRACE ACTIVE — TracerPID: {esc(tracer)}</div>'

    rwx_count = perm_tally.get("rwxp",0)
    rwx_html  = ""
    if rwx_count > 0:
        rwx_html = f'<div class="alert-row">⚠ {rwx_count} RWX (rwxp) memory region(s) present</div>'

    # kernel-managed vs process-memory split
    # Kernel-managed: stat, wchan, limits, namespaces, capabilities, cgroup, io accounting
    # Process-memory: environ, maps, FDs (open by process), cmdline/exe

    return f"""
<details class="pid-block" id="pid-{pid}">
<summary class="pid-summary">
  <span class="pid-num">PID {pid}</span>
  <span class="pid-name">{name}</span>
  <span class="pid-state state-{state[:1].lower()}">{state}</span>
  <span class="pid-cmd">{cmdline[:80]}</span>
  <span class="pid-stats">
    <span title="File Descriptors">FDs:{fd_count}</span>
    <span title="VMAs">VMAs:{maps_count}</span>
    <span title="Threads">Thr:{threads}</span>
    <span title="Audit UID">AUID:{auid}</span>
  </span>
</summary>

<div class="pid-detail">
  {error_html}
  {tracer_html}
  {rwx_html}

  <!-- ═══ SECTION TABS ═══ -->
  <div class="tab-bar" data-pid="{pid}">
    <button class="tab-btn active" data-tab="identity">① Identity</button>
    <button class="tab-btn" data-tab="resources">② Resources</button>
    <button class="tab-btn" data-tab="kernel">③ Kernel State</button>
    <button class="tab-btn" data-tab="memory">④ Memory</button>
    <button class="tab-btn" data-tab="environ">⑤ Environment</button>
    <button class="tab-btn" data-tab="raw">⑥ Raw</button>
  </div>

  <!-- ════════════════════ IDENTITY ════════════════════ -->
  <div class="tab-panel active" data-panel="identity" data-pid="{pid}">
    <div class="two-col-grid">

      <div class="info-card kernel-card">
        <h4>Kernel-Managed Identity</h4>
        <p class="card-note">Cannot be altered by the process itself</p>
        <table class="kv-table">
          <tr><td>PID</td><td class="mono">{pid}</td></tr>
          <tr><td>TGID</td><td class="mono">{esc(iden.get("tgid",""))}</td></tr>
          <tr><td>PPID</td><td class="mono">{ppid}</td></tr>
          <tr><td>AUID (loginuid)</td><td class="mono auid">{auid}</td></tr>
          <tr><td>SessionID</td><td class="mono">{esc(iden.get("sessionid",""))}</td></tr>
          <tr><td>State</td><td class="mono">{state}</td></tr>
          <tr><td>TracerPID</td><td class="mono">{esc(tracer)}</td></tr>
          <tr><td>Threads</td><td class="mono">{threads}</td></tr>
          <tr><td>OOM Score</td><td class="mono">{esc(iden.get("oom_score",""))}</td></tr>
          <tr><td>OOM Adj</td><td class="mono">{esc(iden.get("oom_score_adj",""))}</td></tr>
          <tr><td>Seccomp</td><td class="mono">{esc(iden.get("seccomp",""))}</td></tr>
          <tr><td>NoNewPrivs</td><td class="mono">{esc(iden.get("no_new_privs",""))}</td></tr>
          <tr><td>Ctx Switches (V)</td><td class="mono">{esc(iden.get("voluntary_ctxt_switches",""))}</td></tr>
          <tr><td>Ctx Switches (NV)</td><td class="mono">{esc(iden.get("nonvoluntary_ctxt_switches",""))}</td></tr>
        </table>
      </div>

      <div class="info-card process-card">
        <h4>Process-Visible Identity</h4>
        <p class="card-note">Visible / potentially controlled by the process</p>
        <table class="kv-table">
          <tr><td>Name (comm)</td><td class="mono">{name}</td></tr>
          <tr><td>Exe</td><td class="mono path">{exe}</td></tr>
          <tr><td>CWD</td><td class="mono path">{esc(iden.get("cwd",""))}</td></tr>
          <tr><td>Root (chroot)</td><td class="mono path">{esc(iden.get("root",""))}</td></tr>
          <tr><td>Cmdline</td><td class="mono small">{cmdline}</td></tr>
          <tr><td>UID Stack</td><td class="mono">{uid_row}</td></tr>
          <tr><td>GID Stack</td><td class="mono">{gid_row}</td></tr>
          <tr><td>VM Peak</td><td class="mono">{esc(iden.get("vm_peak_kb",""))}</td></tr>
          <tr><td>VM RSS</td><td class="mono">{esc(iden.get("vm_rss_kb",""))}</td></tr>
          <tr><td>VM Size</td><td class="mono">{esc(iden.get("vm_size_kb",""))}</td></tr>
        </table>
      </div>

      <div class="info-card kernel-card full-span">
        <h4>Capability Bitmasks</h4>
        <p class="card-note">Kernel-enforced privilege tokens</p>
        <table class="kv-table">
          <tr><td>CapEff (Effective)</td><td class="mono">{esc(iden.get("cap_eff",""))}</td><td>{caps_eff}</td></tr>
          <tr><td>CapBnd (Bounding)</td><td class="mono">{esc(iden.get("cap_bnd",""))}</td><td>{caps_bnd}</td></tr>
          <tr><td>CapPrm (Permitted)</td><td class="mono">{esc(iden.get("cap_prm",""))}</td><td></td></tr>
          <tr><td>CapInh (Inheritable)</td><td class="mono">{esc(iden.get("cap_inh",""))}</td><td></td></tr>
          <tr><td>CapAmb (Ambient)</td><td class="mono">{esc(iden.get("cap_amb",""))}</td><td></td></tr>
        </table>
      </div>

      <div class="info-card kernel-card full-span">
        <h4>Signal Masks (hex bitmask)</h4>
        <table class="kv-table">
          <tr><td>Pending</td><td class="mono">{esc(iden.get("sig_pending",""))}</td></tr>
          <tr><td>Blocked</td><td class="mono">{esc(iden.get("sig_blocked",""))}</td></tr>
          <tr><td>Ignored</td><td class="mono">{esc(iden.get("sig_ignored",""))}</td></tr>
          <tr><td>Caught</td><td class="mono">{esc(iden.get("sig_caught",""))}</td></tr>
        </table>
      </div>

    </div>
  </div>

  <!-- ════════════════════ RESOURCES ════════════════════ -->
  <div class="tab-panel" data-panel="resources" data-pid="{pid}">

    <div class="two-col-grid">
      <div class="info-card kernel-card">
        <h4>Namespaces</h4>
        <p class="card-note">Kernel-assigned isolation contexts</p>
        <table class="kv-table">
          <tr><td>net</td><td class="mono small">{ns_net}</td></tr>
          <tr><td>mnt</td><td class="mono small">{ns_mnt}</td></tr>
          <tr><td>uts</td><td class="mono small">{ns_uts}</td></tr>
          <tr><td>pid</td><td class="mono small">{ns_pid}</td></tr>
          <tr><td>user</td><td class="mono small">{ns_user}</td></tr>
        </table>
      </div>
      <div class="info-card kernel-card">
        <h4>I/O Accounting</h4>
        <p class="card-note">Kernel byte counters</p>
        <table class="kv-table">{io_html}</table>
      </div>
      <div class="info-card kernel-card full-span">
        <h4>Resource Limits (ulimit)</h4>
        <table class="data-table">
          <thead><tr><th>Resource</th><th>Soft</th><th>Hard</th></tr></thead>
          <tbody>{lim_html}</tbody>
        </table>
      </div>
      <div class="info-card kernel-card full-span">
        <h4>cgroup Membership</h4>
        <p class="card-note mono small">{cgroup or "not available"}</p>
      </div>
    </div>

    <div class="info-card process-card mt">
      <h4>File Descriptor Table — {fd_count} open handles</h4>
      <p class="card-note">Opened by the process; decoded socket tuples from /proc/net</p>
      <table class="data-table fd-table">
        <thead><tr><th>FD</th><th>Type</th><th>Target / Socket Tuple</th><th>Flags</th></tr></thead>
        <tbody>{fd_html}</tbody>
      </table>
    </div>

  </div>

  <!-- ════════════════════ KERNEL STATE ════════════════════ -->
  <div class="tab-panel" data-panel="kernel" data-pid="{pid}">
    <div class="two-col-grid">
      <div class="info-card kernel-card">
        <h4>Scheduler</h4>
        <p class="card-note">Kernel-managed CPU accounting</p>
        <table class="kv-table">
          <tr><td>wchan</td><td class="mono">{wchan}</td></tr>
          <tr><td>Current/Last Syscall</td><td class="mono small">{syscall}</td></tr>
          <tr><td>Schedstat</td><td class="mono small">{esc(res.get("schedstat",""))}</td></tr>
          <tr><td>cpuset</td><td class="mono">{esc(res.get("cpuset",""))}</td></tr>
          <tr><td>timerslack_ns</td><td class="mono">{esc(ks.get("timerslack_ns",""))}</td></tr>
        </table>
        <h4 class="mt">stat Fields</h4>
        <table class="kv-table">
{"".join(f'<tr><td>{esc(k)}</td><td class="mono">{esc(v)}</td></tr>' for k,v in ks.get("stat_parsed",{}).items())}
        </table>
      </div>
      <div class="info-card kernel-card">
        <h4>smaps_rollup — Aggregated Memory</h4>
        <table class="kv-table">
{"".join(f'<tr><td>{esc(k)}</td><td class="mono">{esc(v)}</td></tr>' for k,v in smaps.items())}
        </table>
        <h4 class="mt">statm (pages × 4KB)</h4>
        <table class="kv-table">
          <tr><td>Size (virtual)</td><td class="mono">{statm.get("size","")} pages = {int(statm.get("size","0") or 0)*4} KB</td></tr>
          <tr><td>Resident</td><td class="mono">{statm.get("resident","")} pages = {rss_kb} KB</td></tr>
          <tr><td>Shared</td><td class="mono">{statm.get("shared","")} pages = {shr_kb} KB</td></tr>
          <tr><td>Text (code)</td><td class="mono">{statm.get("text","")} pages</td></tr>
          <tr><td>Data+Stack</td><td class="mono">{statm.get("data","")} pages</td></tr>
        </table>
      </div>
      <div class="info-card kernel-card full-span">
        <h4>Kernel Stack Trace</h4>
        <p class="card-note">Requires root / ptrace access</p>
        <div class="stack-trace">{stk_html}</div>
      </div>
    </div>
  </div>

  <!-- ════════════════════ MEMORY / VMAs ════════════════════ -->
  <div class="tab-panel" data-panel="memory" data-pid="{pid}">
    <div class="info-card process-card">
      <h4>VMA Permission Tally ({maps_count} segments total)</h4>
      <p class="card-note">Parsed from /proc/{pid}/maps</p>
      {perm_bars}
    </div>
    <div class="info-card process-card mt">
      <h4>Virtual Memory Areas (VMAs)</h4>
      <p class="card-note">rwxp = Read-Write-Execute — high-interest region</p>
      <table class="data-table vma-table">
        <thead><tr><th>Address Range</th><th>Perms</th><th>Offset</th><th>Type</th><th>Path/Label</th></tr></thead>
        <tbody>{vma_html}</tbody>
      </table>
    </div>
  </div>

  <!-- ════════════════════ ENVIRONMENT ════════════════════ -->
  <div class="tab-panel" data-panel="environ" data-pid="{pid}">
    <div class="info-card process-card">
      <h4>Environment Block — {env_count} variables</h4>
      <p class="card-note">Scraped from /proc/{pid}/environ — highlighted rows are forensically significant keys</p>
      <table class="data-table env-table">
        <thead><tr><th>Key</th><th>Value</th></tr></thead>
        <tbody>{env_html}</tbody>
      </table>
    </div>
  </div>

  <!-- ════════════════════ RAW ════════════════════ -->
  <div class="tab-panel" data-panel="raw" data-pid="{pid}">
    <div class="info-card process-card">
      <h4>Raw /proc/{pid}/stat</h4>
      <pre class="raw-pre">{esc(ks.get("stat_raw",""))}</pre>
    </div>
    <div class="info-card kernel-card mt">
      <h4>Scheduling Detail (/proc/{pid}/sched)</h4>
      <pre class="raw-pre">{esc((ks.get("sched","") or "")[:2000])}</pre>
    </div>
    <div class="info-card kernel-card mt">
      <h4>Mount Namespace (/proc/{pid}/mountinfo) — first 20 entries</h4>
      <pre class="raw-pre">{esc(chr(10).join(res.get("mountinfo",[])[:20]))}</pre>
    </div>
  </div>

</div><!-- pid-detail -->
</details>
"""


def generate_html(records, args, ts_str):
    total = len(records)
    collection_ts = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    pid_sections = "\n".join(render_pid_section(r) for r in records if r)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>proc Forensic Report — {collection_ts}</title>
<style>
/* ── DESIGN: Industrial/Utilitarian dark terminal aesthetic ── */
:root {{
  --bg:         #0d0f12;
  --bg2:        #12151a;
  --bg3:        #181c23;
  --bg4:        #1e2330;
  --border:     #2a3040;
  --border2:    #3a4458;
  --text:       #c8d0de;
  --text-dim:   #6b7a96;
  --text-bright:#e8edf5;
  --accent:     #4a9eff;
  --accent2:    #a78bfa;
  --green:      #34d399;
  --yellow:     #fbbf24;
  --red:        #f87171;
  --orange:     #fb923c;
  --kern-bg:    #0f1a14;
  --kern-border:#1a3325;
  --kern-accent:#34d399;
  --proc-bg:    #0f141a;
  --proc-border:#1a2535;
  --proc-accent:#4a9eff;
  --font-mono:  'JetBrains Mono','Fira Code','Cascadia Code',monospace;
  --font-ui:    'IBM Plex Mono','Courier New',monospace;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
html {{ scroll-behavior: smooth; }}
body {{
  background: var(--bg);
  color: var(--text);
  font-family: var(--font-ui);
  font-size: 13px;
  line-height: 1.6;
}}

/* ── TOP HEADER ── */
.site-header {{
  background: linear-gradient(180deg, #0a0c10 0%, #0d0f12 100%);
  border-bottom: 2px solid var(--border2);
  padding: 20px 32px 16px;
  position: sticky; top: 0; z-index: 100;
  display: flex; align-items: center; gap: 24px;
}}
.site-header h1 {{
  font-size: 18px; font-weight: 700; color: var(--text-bright);
  letter-spacing: 0.12em; text-transform: uppercase;
}}
.site-header h1 span {{ color: var(--green); }}
.header-meta {{
  margin-left: auto; display: flex; gap: 20px; align-items: center;
  font-size: 11px; color: var(--text-dim);
}}
.header-meta strong {{ color: var(--accent); }}
.warning-banner {{
  background: #1a1000; border-bottom: 1px solid #3a2800;
  color: var(--yellow); padding: 6px 32px; font-size: 11px;
  letter-spacing: 0.05em;
}}

/* ── FILTER BAR ── */
.filter-bar {{
  padding: 12px 32px; background: var(--bg2);
  border-bottom: 1px solid var(--border);
  display: flex; gap: 12px; align-items: center; flex-wrap: wrap;
}}
.filter-bar input {{
  background: var(--bg3); border: 1px solid var(--border2);
  color: var(--text-bright); padding: 6px 12px;
  font-family: var(--font-mono); font-size: 12px;
  outline: none; width: 280px;
}}
.filter-bar input:focus {{ border-color: var(--accent); }}
.filter-bar label {{ color: var(--text-dim); font-size: 11px; }}
.stats-chips {{ margin-left: auto; display: flex; gap: 8px; }}
.chip {{
  padding: 3px 10px; font-size: 11px;
  background: var(--bg4); border: 1px solid var(--border2);
  color: var(--text-dim);
}}
.chip strong {{ color: var(--accent); }}

/* ── PID LIST ── */
.pid-list {{ padding: 16px 32px; max-width: 1800px; margin: 0 auto; }}

/* ── PID BLOCK ── */
.pid-block {{
  background: var(--bg2);
  border: 1px solid var(--border);
  margin-bottom: 4px;
  transition: border-color 0.15s;
}}
.pid-block[open] {{ border-color: var(--border2); }}
.pid-block[open] .pid-summary {{ background: var(--bg3); }}

.pid-summary {{
  padding: 8px 16px;
  cursor: pointer;
  display: flex; align-items: center; gap: 12px;
  list-style: none; user-select: none;
  transition: background 0.1s;
}}
.pid-summary::-webkit-details-marker {{ display: none; }}
.pid-summary:hover {{ background: var(--bg3); }}

.pid-num {{
  font-weight: 700; color: var(--accent); font-size: 12px;
  min-width: 64px;
}}
.pid-name {{
  font-weight: 600; color: var(--text-bright);
  min-width: 120px; max-width: 120px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}}
.pid-state {{
  font-size: 10px; padding: 1px 6px;
  border: 1px solid; text-transform: uppercase; letter-spacing: 0.08em;
}}
.state-s {{ color: var(--green); border-color: var(--green); background: #0f2018; }}
.state-r {{ color: var(--yellow); border-color: var(--yellow); background: #1a1500; }}
.state-z {{ color: var(--red); border-color: var(--red); background: #1a0f0f; }}
.state-d {{ color: var(--orange); border-color: var(--orange); background: #1a1208; }}
.state-t {{ color: var(--accent2); border-color: var(--accent2); background: #140f1a; }}
.pid-cmd {{
  color: var(--text-dim); font-size: 11px; flex: 1;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}}
.pid-stats {{
  display: flex; gap: 10px; font-size: 10px; color: var(--text-dim);
  margin-left: auto;
}}
.pid-stats span {{ white-space: nowrap; }}

/* ── DETAIL AREA ── */
.pid-detail {{
  border-top: 1px solid var(--border);
  background: var(--bg);
}}
.alert-row {{
  padding: 6px 16px;
  background: #1a0f0f; border-bottom: 1px solid #3a1515;
  color: var(--red); font-size: 11px; font-weight: 600;
}}

/* ── TABS ── */
.tab-bar {{
  display: flex; gap: 0;
  border-bottom: 1px solid var(--border);
  background: var(--bg2);
  overflow-x: auto;
}}
.tab-btn {{
  background: none; border: none;
  color: var(--text-dim); padding: 9px 18px;
  font-family: var(--font-mono); font-size: 11px;
  cursor: pointer; border-bottom: 2px solid transparent;
  white-space: nowrap; transition: all 0.12s;
}}
.tab-btn:hover {{ color: var(--text); background: var(--bg3); }}
.tab-btn.active {{ color: var(--accent); border-bottom-color: var(--accent); }}

.tab-panel {{ display: none; padding: 16px; }}
.tab-panel.active {{ display: block; }}

/* ── CARDS ── */
.two-col-grid {{
  display: grid; grid-template-columns: 1fr 1fr; gap: 12px;
}}
.full-span {{ grid-column: 1 / -1; }}
.mt {{ margin-top: 12px; }}

.info-card {{
  padding: 12px 14px;
  border: 1px solid;
}}
.kernel-card {{
  background: var(--kern-bg);
  border-color: var(--kern-border);
}}
.kernel-card h4 {{ color: var(--kern-accent); }}
.process-card {{
  background: var(--proc-bg);
  border-color: var(--proc-border);
}}
.process-card h4 {{ color: var(--proc-accent); }}
.info-card h4 {{
  font-size: 11px; text-transform: uppercase;
  letter-spacing: 0.1em; margin-bottom: 4px;
}}
.card-note {{
  font-size: 10px; color: var(--text-dim);
  margin-bottom: 8px; font-style: italic;
}}

/* ── TABLES ── */
.kv-table {{ width: 100%; border-collapse: collapse; }}
.kv-table td {{
  padding: 3px 8px 3px 0; border-bottom: 1px solid #1a1e28;
  vertical-align: top;
}}
.kv-table td:first-child {{
  color: var(--text-dim); white-space: nowrap;
  padding-right: 16px; width: 160px; font-size: 11px;
}}

.data-table {{
  width: 100%; border-collapse: collapse; margin-top: 8px;
  font-size: 11px;
}}
.data-table th {{
  background: var(--bg4); color: var(--text-dim);
  padding: 5px 8px; text-align: left;
  border-bottom: 1px solid var(--border2);
  text-transform: uppercase; font-size: 10px; letter-spacing: 0.08em;
}}
.data-table td {{
  padding: 3px 8px; border-bottom: 1px solid var(--border);
  vertical-align: top;
}}
.data-table tr:hover td {{ background: var(--bg3); }}

/* FD types */
.fd-badge {{
  padding: 1px 5px; font-size: 10px;
  border: 1px solid; display: inline-block;
}}
.fd-socket {{ color: #4a9eff; border-color: #1a3055; background: #0a1525; }}
.fd-pipe   {{ color: #fbbf24; border-color: #3a2800; background: #180f00; }}
.fd-dev    {{ color: #a78bfa; border-color: #2a1a55; background: #100a25; }}
.fd-anon   {{ color: #6b7a96; border-color: #2a3040; background: #0d0f12; }}
.fd-file   {{ color: #34d399; border-color: #0f2a1a; background: #081510; }}
.fd-other  {{ color: #6b7a96; border-color: #2a3040; background: transparent; }}
.net-tuple {{
  color: var(--green); font-size: 10px; margin-left: 8px;
  background: #0a1a10; padding: 1px 6px; border: 1px solid #1a3025;
}}
.net-tuple em {{ color: var(--text-dim); font-style: normal; }}

/* VMA */
.vma-table .vma-danger td {{ background: #1a0d0d; color: var(--red); }}
.perm-cell {{ font-weight: 600; letter-spacing: 0.05em; }}
.path-cell {{ max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.truncated-note {{
  color: var(--text-dim); font-size: 10px; font-style: italic;
  padding: 6px 8px !important; text-align: center;
}}

/* Perm bars */
.perm-bar-row {{
  display: flex; align-items: center; gap: 10px;
  margin-bottom: 5px; font-size: 11px;
}}
.perm-label {{ width: 42px; font-family: var(--font-mono); color: var(--text-dim); }}
.perm-bar-bg {{
  flex: 1; height: 14px; background: var(--bg4);
  border: 1px solid var(--border);
  position: relative; overflow: hidden;
}}
.perm-bar {{
  height: 100%; transition: width 0.3s;
}}
.perm-bar-danger {{ outline: 1px solid var(--red); }}
.perm-count {{ width: 36px; text-align: right; color: var(--text-dim); }}

/* Env */
.env-table .env-sensitive td {{ background: #1a1200; }}
.env-key {{
  color: var(--yellow); font-family: var(--font-mono);
  white-space: nowrap; padding-right: 16px; font-size: 11px;
}}
.env-val {{
  color: var(--text); font-family: var(--font-mono);
  word-break: break-all; font-size: 11px;
}}

/* Cap badges */
.cap-badge {{
  display: inline-block; margin: 1px 2px;
  padding: 1px 5px; font-size: 9px;
  background: #1a0f2a; border: 1px solid #3a1a6a; color: var(--accent2);
  text-transform: uppercase; letter-spacing: 0.06em;
}}
.auid {{ color: var(--orange); font-weight: 600; }}

/* Stack trace */
.stack-trace {{
  background: var(--bg); border: 1px solid var(--border);
  padding: 8px 12px;
}}
.stack-frame {{
  font-family: var(--font-mono); font-size: 11px; color: var(--text-dim);
  padding: 1px 0;
}}
.stack-frame:before {{ content: "→ "; color: var(--accent2); }}

/* Raw pre */
.raw-pre {{
  font-family: var(--font-mono); font-size: 11px;
  color: var(--text-dim); white-space: pre-wrap; word-break: break-all;
  padding: 8px; background: var(--bg); border: 1px solid var(--border);
  max-height: 300px; overflow-y: auto;
}}

/* Error */
.error-block {{
  background: #1a0d0d; border: 1px solid #3a1515;
  padding: 8px 12px; margin: 8px 16px;
}}
.error-block pre {{
  color: var(--red); font-size: 11px; white-space: pre-wrap;
}}

/* Misc */
.mono  {{ font-family: var(--font-mono); }}
.small {{ font-size: 11px; }}
.muted {{ color: var(--text-dim); font-style: italic; }}
.path  {{ color: var(--accent); word-break: break-all; }}

/* Scrollbars */
::-webkit-scrollbar {{ width: 6px; height: 6px; }}
::-webkit-scrollbar-track {{ background: var(--bg); }}
::-webkit-scrollbar-thumb {{ background: var(--border2); }}

/* LEGEND */
.legend {{
  display: flex; gap: 16px; flex-wrap: wrap;
  padding: 10px 32px; background: var(--bg2);
  border-bottom: 1px solid var(--border);
  font-size: 11px; color: var(--text-dim);
}}
.legend-item {{ display: flex; align-items: center; gap: 6px; }}
.legend-dot {{ width: 10px; height: 10px; border: 1px solid; }}
.ld-kernel  {{ background: var(--kern-bg); border-color: var(--kern-border); }}
.ld-proc    {{ background: var(--proc-bg); border-color: var(--proc-border); }}

@media (max-width: 900px) {{
  .two-col-grid {{ grid-template-columns: 1fr; }}
}}
</style>
</head>
<body>

<header class="site-header">
  <div>
    <div style="font-size:10px;color:var(--text-dim);letter-spacing:0.15em;text-transform:uppercase;margin-bottom:4px">Linux /proc Forensic Aggregator v{VERSION}</div>
    <h1>/proc <span>Raw Telemetry Report</span></h1>
  </div>
  <div class="header-meta">
    <span>Collected: <strong>{collection_ts}</strong></span>
    <span>PIDs: <strong>{total}</strong></span>
    <span>Host: <strong id="hostname">—</strong></span>
  </div>
</header>

<div class="warning-banner">
  ⚠  RAW KERNEL TELEMETRY — NO INTERPRETATION — ANALYST CONCLUSIONS ARE INDEPENDENT OF THIS DATA
</div>

<div class="legend">
  <span>Card Legend:</span>
  <div class="legend-item"><div class="legend-dot ld-kernel"></div>Kernel-managed (cannot be altered by the process)</div>
  <div class="legend-item"><div class="legend-dot ld-proc"></div>Process-visible / process-controlled memory</div>
</div>

<div class="filter-bar">
  <label>Filter:</label>
  <input type="text" id="filterInput" placeholder="PID, name, exe, cmdline, user …" oninput="filterPids()">
  <label><input type="checkbox" id="showRoots" onchange="filterPids()"> Root only</label>
  <label><input type="checkbox" id="showCaps"  onchange="filterPids()"> Has capabilities</label>
  <label><input type="checkbox" id="showNet"   onchange="filterPids()"> Has sockets</label>
  <label><input type="checkbox" id="showRWX"   onchange="filterPids()"> Has RWX VMAs</label>
  <div class="stats-chips">
    <div class="chip">Total: <strong>{total}</strong></div>
    <div class="chip" id="visChip">Shown: <strong>{total}</strong></div>
  </div>
</div>

<div class="pid-list" id="pidList">
{pid_sections}
</div>

<script>
// ── Tab switching ──
document.addEventListener('click', function(e) {{
  if (!e.target.matches('.tab-btn')) return;
  const bar = e.target.closest('.tab-bar');
  const pid = bar.dataset.pid;
  const tab = e.target.dataset.tab;
  // deactivate all buttons in this bar
  bar.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  e.target.classList.add('active');
  // deactivate all panels for this pid
  document.querySelectorAll(`.tab-panel[data-pid="${{pid}}"]`).forEach(p => p.classList.remove('active'));
  const panel = document.querySelector(`.tab-panel[data-panel="${{tab}}"][data-pid="${{pid}}"]`);
  if (panel) panel.classList.add('active');
}});

// ── Filter ──
function filterPids() {{
  const query = document.getElementById('filterInput').value.toLowerCase();
  const rootOnly = document.getElementById('showRoots').checked;
  const capsOnly = document.getElementById('showCaps').checked;
  const netOnly  = document.getElementById('showNet').checked;
  const rwxOnly  = document.getElementById('showRWX').checked;

  let visible = 0;
  document.querySelectorAll('.pid-block').forEach(block => {{
    const text = block.textContent.toLowerCase();
    let show = text.includes(query);
    if (rootOnly && !text.includes('uid: 0') && !text.includes('uid\\t0')) show = false;
    if (capsOnly && !block.querySelector('.cap-badge')) show = false;
    if (netOnly  && !block.querySelector('.fd-socket')) show = false;
    if (rwxOnly  && !block.querySelector('.vma-danger')) show = false;
    block.style.display = show ? '' : 'none';
    if (show) visible++;
  }});
  document.getElementById('visChip').innerHTML = `Shown: <strong>${{visible}}</strong>`;
}}

// ── Hostname ──
document.getElementById('hostname').textContent = location.hostname || 'local';
</script>
</body>
</html>"""


# ─────────────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Raw /proc forensic aggregator — non-interpretive telemetry sweep",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("-o", "--output", default=None,
        help="Output HTML path (default: ./proc_report_<ts>.html)")
    parser.add_argument("-p", "--pids", default=None,
        help="Comma-separated PIDs (default: all)")
    parser.add_argument("--no-env", action="store_true",
        help="Skip environment block collection")
    parser.add_argument("--no-maps", action="store_true",
        help="Skip VMA maps collection")
    parser.add_argument("--json", action="store_true",
        help="Also write raw JSON alongside HTML")
    parser.add_argument("--quiet", action="store_true",
        help="Suppress progress output")
    args = parser.parse_args()

    ts_str = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    out_path = args.output or f"proc_report_{ts_str}.html"

    if not args.quiet:
        print(f"[+] proc_forensics_collector.py v{VERSION}")
        print(f"[+] Collection started: {ts_str} UTC")
        if os.geteuid() != 0:
            print("[!] WARNING: Not running as root — some fields will be unavailable")

    # Build socket table once
    if not args.quiet:
        print("[+] Building network socket table from /proc/net …")
    socket_table = build_socket_table()
    if not args.quiet:
        print(f"    {len(socket_table)} socket inodes indexed")

    # PID list
    if args.pids:
        pids = [int(p.strip()) for p in args.pids.split(",")]
    else:
        pids = get_all_pids()

    if not args.quiet:
        print(f"[+] Collecting telemetry for {len(pids)} PIDs …")

    records = []
    for i, pid in enumerate(pids):
        if not args.quiet and i % 50 == 0:
            print(f"    {i}/{len(pids)} …", end="\r", flush=True)
        rec = collect_pid(pid, socket_table, args)
        if rec:
            records.append(rec)

    if not args.quiet:
        print(f"\n[+] Collected {len(records)} process records")

    # JSON export
    if args.json:
        json_path = out_path.replace(".html", ".json")
        with open(json_path, "w") as f:
            json.dump(records, f, default=str, indent=2)
        if not args.quiet:
            print(f"[+] JSON written: {json_path}")

    # HTML report
    if not args.quiet:
        print("[+] Rendering HTML report …")
    html = generate_html(records, args, ts_str)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)

    size_kb = os.path.getsize(out_path) // 1024
    if not args.quiet:
        print(f"[+] Report written: {out_path}  ({size_kb} KB)")
        print("[+] Open in any modern browser — no server required")


if __name__ == "__main__":
    main()
