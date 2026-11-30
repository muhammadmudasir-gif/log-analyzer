#!/usr/bin/env python3
"""Log Analyzer: find failed logins and suspicious IPs, SOC-analyst style.

Understands:
  * Linux SSH auth logs (/var/log/auth.log, /var/log/secure)
  * Apache/Nginx access logs (common/combined format)

Detections:
  * Brute force      - many failures from one IP
  * Password spray   - one IP failing against many different usernames
  * Compromise       - a SUCCESSFUL login from an IP that previously failed (highest priority)
  * Invalid users    - probing for accounts that do not exist
  * Web probing      - repeated 401/403/404 and known attack paths (.env, wp-login, ../ ...)

Usage:
    python loganalyzer.py samples/auth.log
    python loganalyzer.py samples/access.log --type web --json
    python loganalyzer.py auth.log --threshold 5 --year 2026
"""
import argparse
import collections
import ipaddress
import json
import re
import sys
from datetime import datetime

MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

SSH_TS = r"(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
IP = r"(?P<ip>[0-9a-fA-F:.]{3,45})"
SSH_FAILED = re.compile(SSH_TS + r".*?sshd\[\d+\]: Failed (?P<method>password|publickey|keyboard-interactive/pam) for (?P<invalid>invalid user )?(?P<user>\S+) from " + IP + r" port")
SSH_INVALID = re.compile(SSH_TS + r".*?sshd\[\d+\]: Invalid user (?P<user>\S*) from " + IP)
SSH_ACCEPT = re.compile(SSH_TS + r".*?sshd\[\d+\]: Accepted (?P<method>\S+) for (?P<user>\S+) from " + IP + r" port")
WEB_LINE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S*)[^"]*" (?P<status>\d{3}) (?P<size>\S+)')

ATTACK_PATHS = [
    r"\.\./", r"%2e%2e", r"/etc/passwd", r"\.env\b", r"wp-login\.php", r"xmlrpc\.php", r"phpmyadmin",
    r"/admin\b", r"\.git/", r"cmd\.exe", r"/bin/sh", r"union(\s|%20|\+)select", r"<script", r"%3cscript",
    r"/\.aws/", r"backup\.(zip|sql|tar)", r"shell\.php", r"eval\(", r"base64_decode",
]
ATTACK_RE = re.compile("|".join(ATTACK_PATHS), re.IGNORECASE)


def valid_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback
    except ValueError:
        return False


def parse_ssh_time(m, year):
    try:
        return datetime(year, MONTHS[m.group("mon")], int(m.group("day")),
                        *[int(x) for x in m.group("time").split(":")])
    except (ValueError, KeyError):
        return None


def parse_ssh(lines, year):
    """Return (events, skipped). Every non-empty line is either turned into an event or counted
    as skipped, so the totals always add up: events + skipped == non-empty lines."""
    events, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        parsed = False
        if "sshd[" in line:
            for kind, rx in (("fail", SSH_FAILED), ("invalid", SSH_INVALID), ("ok", SSH_ACCEPT)):
                m = rx.search(line)
                if not m:
                    continue
                ip = m.group("ip").rstrip(":.")
                if valid_ip(ip):
                    user = m.group("user") or "(empty)"
                    invalid = kind == "invalid" or bool(m.groupdict().get("invalid"))
                    events.append({"type": kind, "ip": ip, "user": user, "invalid_user": invalid,
                                   "time": parse_ssh_time(m, year), "line": line.strip()})
                    parsed = True
                break
        if not parsed:
            skipped += 1
    return events, skipped


def parse_web(lines):
    events, bad = [], 0
    for line in lines:
        line = line.rstrip("\n")
        if not line.strip():
            continue
        m = WEB_LINE.match(line)
        if not m:
            bad += 1
            continue
        ip = m.group("ip")
        if not valid_ip(ip):
            bad += 1
            continue
        try:
            ts = datetime.strptime(m.group("ts").split()[0], "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            ts = None
        events.append({"ip": ip, "method": m.group("method"), "path": m.group("path"),
                       "status": int(m.group("status")), "time": ts})
    return events, bad


def analyze_ssh(events, threshold=5, spray_users=3):
    fails = collections.defaultdict(list)
    invalid = collections.defaultdict(set)
    ok = collections.defaultdict(list)
    for e in events:
        if e["type"] in ("fail", "invalid"):
            fails[e["ip"]].append(e)
            if e["invalid_user"]:
                invalid[e["ip"]].add(e["user"])
        elif e["type"] == "ok":
            ok[e["ip"]].append(e)
    findings = []
    for ip, fl in fails.items():
        users = {e["user"] for e in fl}
        n = len(fl)
        if n >= threshold:
            findings.append({"severity": "high", "type": "brute_force", "ip": ip, "count": n,
                             "detail": f"{n} failed logins from {ip} against {len(users)} account(s)"})
        if len(users) >= spray_users and n >= spray_users:
            findings.append({"severity": "high", "type": "password_spray", "ip": ip, "count": len(users),
                             "detail": f"{ip} tried {len(users)} different usernames ({', '.join(sorted(users)[:5])})"})
        if len(invalid[ip]) >= 2:
            findings.append({"severity": "medium", "type": "invalid_users", "ip": ip, "count": len(invalid[ip]),
                             "detail": f"{ip} probed {len(invalid[ip])} nonexistent accounts"})
    for ip, okl in ip_items(ok):
        if ip in fails and len(fails[ip]) >= 2:
            # success must come after at least one failure to count as a likely compromise
            first_fail = min((e["time"] for e in fails[ip] if e["time"]), default=None)
            hit = [e for e in okl if first_fail is None or e["time"] is None or e["time"] >= first_fail]
            if hit:
                findings.append({"severity": "critical", "type": "possible_compromise", "ip": ip,
                                 "count": len(fails[ip]),
                                 "detail": f"{ip} logged in successfully as '{hit[0]['user']}' AFTER {len(fails[ip])} failures. Investigate now."})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], -f["count"], f["ip"]))
    top = top_n({ip: len(v) for ip, v in fails.items()})
    return {"kind": "ssh", "total_events": len(events),
            "failed_logins": sum(len(v) for v in fails.values()),
            "successful_logins": sum(len(v) for v in ok.values()),
            "unique_attacker_ips": len(fails), "top_ips": [{"ip": i, "failures": c} for i, c in top],
            "findings": findings}


def top_n(counts, n=10):
    """Highest count first; ties broken alphabetically so the report never depends on line order."""
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]


def ip_items(d):
    return sorted(d.items())


def analyze_web(events, threshold=10):
    per_ip = collections.defaultdict(lambda: {"total": 0, "err": 0, "attack": 0, "paths": set(), "e401": 0})
    for e in events:
        s = per_ip[e["ip"]]
        s["total"] += 1
        if e["status"] in (401, 403, 404):
            s["err"] += 1
        if e["status"] == 401:
            s["e401"] += 1
        if ATTACK_RE.search(e["path"]):
            s["attack"] += 1
            s["paths"].add(e["path"][:60])
    findings = []
    for ip, s in per_ip.items():
        if s["attack"] >= 1:
            findings.append({"severity": "high" if s["attack"] >= 3 else "medium", "type": "attack_paths", "ip": ip,
                             "count": s["attack"],
                             "detail": f"{ip} requested {s['attack']} known attack path(s): {', '.join(sorted(s['paths'])[:3])}"})
        if s["err"] >= threshold:
            findings.append({"severity": "medium", "type": "scanning", "ip": ip, "count": s["err"],
                             "detail": f"{ip} caused {s['err']} 401/403/404 responses (likely scanning)"})
        if s["e401"] >= max(threshold // 2, 3):
            findings.append({"severity": "high", "type": "web_brute_force", "ip": ip, "count": s["e401"],
                             "detail": f"{ip} got {s['e401']} 401 Unauthorized responses (credential guessing)"})
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (order[f["severity"]], -f["count"], f["ip"]))
    top = top_n({ip: s["total"] for ip, s in per_ip.items()})
    return {"kind": "web", "total_events": len(events), "unique_ips": len(per_ip),
            "top_ips": [{"ip": i, "requests": c} for i, c in top], "findings": findings}


def detect_type(lines):
    ssh = web = 0
    for line in lines[:200]:
        if "sshd[" in line: ssh += 1
        elif WEB_LINE.match(line): web += 1
    return "ssh" if ssh >= web and ssh > 0 else "web" if web > 0 else "unknown"


def run(text, kind="auto", threshold=5, year=None):
    lines = text.splitlines()
    year = year or datetime.now().year
    if kind == "auto":
        kind = detect_type(lines)
    if kind == "ssh":
        ev, bad = parse_ssh(lines, year)
        r = analyze_ssh(ev, threshold)
    elif kind == "web":
        ev, bad = parse_web(lines)
        r = analyze_web(ev, max(threshold * 2, 10))
    else:
        return {"kind": "unknown", "total_events": 0, "findings": [], "skipped_lines": len([l for l in lines if l.strip()]),
                "error": "Could not recognise this log format (expected SSH auth log or Apache/Nginx access log)."}
    r["skipped_lines"] = bad
    r["private_ips"] = sorted({f["ip"] for f in r["findings"] if is_private(f["ip"])})
    return r


def main(argv=None):
    ap = argparse.ArgumentParser(description="Analyze logs for failed logins and suspicious IPs.")
    ap.add_argument("file", help="Log file, or '-' for stdin")
    ap.add_argument("--type", choices=["auto", "ssh", "web"], default="auto")
    ap.add_argument("--threshold", type=int, default=5, help="Failures before an IP is flagged (default 5)")
    ap.add_argument("--year", type=int, help="Year for syslog timestamps (default: current)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.threshold < 1:
        print("error: --threshold must be >= 1", file=sys.stderr)
        return 2
    try:
        text = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8", errors="replace").read()
    except OSError as e:
        print(f"error: {e.strerror}: {args.file}", file=sys.stderr)
        return 2
    r = run(text, args.type, args.threshold, args.year)
    if args.json:
        print(json.dumps(r, indent=2, default=str))
    else:
        if r.get("error"):
            print("error:", r["error"], file=sys.stderr)
            return 2
        print(f"Log type: {r['kind']}   events parsed: {r['total_events']}   skipped lines: {r['skipped_lines']}")
        if r["kind"] == "ssh":
            print(f"Failed logins: {r['failed_logins']}   Successful: {r['successful_logins']}   Attacker IPs: {r['unique_attacker_ips']}")
        print("\nFINDINGS")
        if not r["findings"]:
            print("  none, nothing suspicious above the threshold")
        for f in r["findings"]:
            print(f"  [{f['severity'].upper():8}] {f['type']:20} {f['detail']}")
        print("\nTOP IPs")
        for t in r["top_ips"][:5]:
            print(f"  {t['ip']:<40} {t.get('failures', t.get('requests'))}")
    return 1 if any(f["severity"] in ("critical", "high") for f in r["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
