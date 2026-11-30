// Browser port of loganalyzer.py (same rules, same output shape).
(function (root) {
  const MONTHS = { Jan:1, Feb:2, Mar:3, Apr:4, May:5, Jun:6, Jul:7, Aug:8, Sep:9, Oct:10, Nov:11, Dec:12 };
  const TS = "(?<mon>[A-Z][a-z]{2})\\s+(?<day>\\d{1,2})\\s+(?<time>\\d{2}:\\d{2}:\\d{2})";
  const IPX = "(?<ip>[0-9a-fA-F:.]{3,45})";
  const SSH_FAILED = new RegExp(TS + ".*?sshd\\[\\d+\\]: Failed (?<method>password|publickey|keyboard-interactive/pam) for (?<invalid>invalid user )?(?<user>\\S+) from " + IPX + " port");
  const SSH_INVALID = new RegExp(TS + ".*?sshd\\[\\d+\\]: Invalid user (?<user>\\S*) from " + IPX);
  const SSH_ACCEPT = new RegExp(TS + ".*?sshd\\[\\d+\\]: Accepted (?<method>\\S+) for (?<user>\\S+) from " + IPX + " port");
  const WEB_LINE = /^(?<ip>\S+) \S+ \S+ \[(?<ts>[^\]]+)\] "(?<method>[A-Z]+) (?<path>\S*)[^"]*" (?<status>\d{3}) (?<size>\S+)/;
  const ATTACK_RE = new RegExp([
    "\\.\\./", "%2e%2e", "/etc/passwd", "\\.env\\b", "wp-login\\.php", "xmlrpc\\.php", "phpmyadmin", "/admin\\b", "\\.git/",
    "cmd\\.exe", "/bin/sh", "union(\\s|%20|\\+)select", "<script", "%3cscript", "/\\.aws/", "backup\\.(zip|sql|tar)", "shell\\.php", "eval\\(", "base64_decode",
  ].join("|"), "i");

  function validIp(s) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split(".").every((p) => +p <= 255);
    if (s.includes(":") && /^[0-9a-fA-F:.]+$/.test(s)) {
      if ((s.match(/::/g) || []).length > 1) return false;
      const parts = s.split(":");
      if (parts.length < 3 || parts.length > 8) return false;
      return parts.every((p) => p === "" || /^[0-9a-fA-F]{1,4}$/.test(p) || /^\d{1,3}(\.\d{1,3}){3}$/.test(p));
    }
    return false;
  }
  function isPrivate(ip) {
    if (ip === "::1") return true;
    const m = ip.match(/^(\d+)\.(\d+)\./);
    if (!m) return /^f[cd][0-9a-f]{2}:/i.test(ip) || /^fe80:/i.test(ip);
    const a = +m[1], b = +m[2];
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  function sshTime(g, year) {
    const mon = MONTHS[g.mon]; const day = +g.day; const [h, mi, s] = g.time.split(":").map(Number);
    if (!mon || h > 23 || mi > 59 || s > 59 || day < 1) return null;
    const d = new Date(Date.UTC(year, mon - 1, day, h, mi, s));
    if (d.getUTCMonth() !== mon - 1 || d.getUTCDate() !== day) return null;
    return d.getTime();
  }
  function parseSsh(lines, year) {
    const events = []; let skipped = 0;
    for (const line of lines) {
      if (!line.trim()) continue;
      let parsed = false;
      if (line.includes("sshd[")) {
        for (const [kind, rx] of [["fail", SSH_FAILED], ["invalid", SSH_INVALID], ["ok", SSH_ACCEPT]]) {
          const m = rx.exec(line);
          if (!m) continue;
          const ip = m.groups.ip.replace(/[:.]+$/, "");
          if (validIp(ip)) {
            events.push({ type: kind, ip, user: m.groups.user || "(empty)", invalid_user: kind === "invalid" || !!m.groups.invalid, time: sshTime(m.groups, year) });
            parsed = true;
          }
          break;
        }
      }
      if (!parsed) skipped++;
    }
    return { events, skipped };
  }
  function parseWeb(lines) {
    const events = []; let skipped = 0;
    for (const raw of lines) {
      if (!raw.trim()) continue;
      const m = WEB_LINE.exec(raw);
      if (!m || !validIp(m.groups.ip)) { skipped++; continue; }
      events.push({ ip: m.groups.ip, method: m.groups.method, path: m.groups.path, status: +m.groups.status });
    }
    return { events, skipped };
  }
  const ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
  const cmp = (a, b) => ORDER[a.severity] - ORDER[b.severity] || b.count - a.count || (a.ip < b.ip ? -1 : a.ip > b.ip ? 1 : 0);
  function topN(map, key) {
    return [...map.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 10).map(([ip, c]) => ({ ip, [key]: c }));
  }
  function analyzeSsh(events, threshold = 5, sprayUsers = 3) {
    const fails = new Map(), invalid = new Map(), ok = new Map();
    for (const e of events) {
      if (e.type === "fail" || e.type === "invalid") {
        if (!fails.has(e.ip)) fails.set(e.ip, []);
        fails.get(e.ip).push(e);
        if (e.invalid_user) { if (!invalid.has(e.ip)) invalid.set(e.ip, new Set()); invalid.get(e.ip).add(e.user); }
      } else if (e.type === "ok") { if (!ok.has(e.ip)) ok.set(e.ip, []); ok.get(e.ip).push(e); }
    }
    const findings = [];
    for (const [ip, fl] of fails) {
      const users = new Set(fl.map((e) => e.user)); const n = fl.length;
      if (n >= threshold) findings.push({ severity: "high", type: "brute_force", ip, count: n, detail: n + " failed logins from " + ip + " against " + users.size + " account(s)" });
      if (users.size >= sprayUsers && n >= sprayUsers) findings.push({ severity: "high", type: "password_spray", ip, count: users.size, detail: ip + " tried " + users.size + " different usernames (" + [...users].sort().slice(0, 5).join(", ") + ")" });
      const inv = invalid.get(ip);
      if (inv && inv.size >= 2) findings.push({ severity: "medium", type: "invalid_users", ip, count: inv.size, detail: ip + " probed " + inv.size + " nonexistent accounts" });
    }
    for (const ip of [...ok.keys()].sort()) {
      const okl = ok.get(ip);
      if (fails.has(ip) && fails.get(ip).length >= 2) {
        const times = fails.get(ip).map((e) => e.time).filter((t) => t !== null);
        const firstFail = times.length ? Math.min(...times) : null;
        const hit = okl.filter((e) => firstFail === null || e.time === null || e.time >= firstFail);
        if (hit.length) findings.push({ severity: "critical", type: "possible_compromise", ip, count: fails.get(ip).length, detail: ip + " logged in successfully as '" + hit[0].user + "' AFTER " + fails.get(ip).length + " failures. Investigate now." });
      }
    }
    findings.sort(cmp);
    let failedTotal = 0; for (const v of fails.values()) failedTotal += v.length;
    let okTotal = 0; for (const v of ok.values()) okTotal += v.length;
    const counts = new Map([...fails].map(([ip, v]) => [ip, v.length]));
    return { kind: "ssh", total_events: events.length, failed_logins: failedTotal, successful_logins: okTotal, unique_attacker_ips: fails.size, top_ips: topN(counts, "failures"), findings };
  }
  function analyzeWeb(events, threshold = 10) {
    const per = new Map();
    for (const e of events) {
      if (!per.has(e.ip)) per.set(e.ip, { total: 0, err: 0, attack: 0, paths: new Set(), e401: 0 });
      const s = per.get(e.ip); s.total++;
      if (e.status === 401 || e.status === 403 || e.status === 404) s.err++;
      if (e.status === 401) s.e401++;
      if (ATTACK_RE.test(e.path)) { s.attack++; s.paths.add(e.path.slice(0, 60)); }
    }
    const findings = [];
    for (const [ip, s] of per) {
      if (s.attack >= 1) findings.push({ severity: s.attack >= 3 ? "high" : "medium", type: "attack_paths", ip, count: s.attack, detail: ip + " requested " + s.attack + " known attack path(s): " + [...s.paths].sort().slice(0, 3).join(", ") });
      if (s.err >= threshold) findings.push({ severity: "medium", type: "scanning", ip, count: s.err, detail: ip + " caused " + s.err + " 401/403/404 responses (likely scanning)" });
      if (s.e401 >= Math.max(Math.floor(threshold / 2), 3)) findings.push({ severity: "high", type: "web_brute_force", ip, count: s.e401, detail: ip + " got " + s.e401 + " 401 Unauthorized responses (credential guessing)" });
    }
    findings.sort(cmp);
    return { kind: "web", total_events: events.length, unique_ips: per.size, top_ips: topN(new Map([...per].map(([ip, s]) => [ip, s.total])), "requests"), findings };
  }
  function detectType(lines) {
    let ssh = 0, web = 0;
    for (const l of lines.slice(0, 200)) { if (l.includes("sshd[")) ssh++; else if (WEB_LINE.test(l)) web++; }
    return ssh >= web && ssh > 0 ? "ssh" : web > 0 ? "web" : "unknown";
  }
  function run(text, kind = "auto", threshold = 5, year = new Date().getFullYear()) {
    const lines = text.split(/\r?\n/);
    if (kind === "auto") kind = detectType(lines);
    let r, skipped = 0;
    if (kind === "ssh") { const p = parseSsh(lines, year); skipped = p.skipped; r = analyzeSsh(p.events, threshold); }
    else if (kind === "web") { const p = parseWeb(lines); skipped = p.skipped; r = analyzeWeb(p.events, Math.max(threshold * 2, 10)); }
    else return { kind: "unknown", total_events: 0, findings: [], skipped_lines: lines.filter((l) => l.trim()).length, error: "Could not recognise this log format (expected SSH auth log or Apache/Nginx access log)." };
    r.skipped_lines = skipped;
    return r;
  }
  root.LogAnalyzer = { run, parseSsh, parseWeb, detectType, validIp };
})(typeof window !== "undefined" ? window : globalThis);
