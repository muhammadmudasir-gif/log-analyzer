const fs = require("fs"), path = require("path");
module.exports = async ({ $, $$, click, type, test, assert, window }) => {
  const sev = () => $$("#findings .finding").map((f) => f.className.replace("finding ", ""));
  await test("empty state on load", async () => { assert.ok($("#out").hidden); assert.ok(!$("#empty").hidden); });
  await test("SSH sample: critical compromise first, then brute force/spray/invalid", async () => {
    click($('[data-s="ssh"]'));
    assert.deepStrictEqual(sev(), ["critical", "high", "high", "medium"]);
    assert.ok($("#findings").textContent.includes("203.0.113.77 logged in successfully"));
    assert.ok($("#kpis").textContent.includes("ssh"));
  });
  await test("SSH sample reports skipped lines honestly (2 skipped, 14 parsed)", async () => {
    assert.ok($("#kpis").textContent.includes("14") && $("#kpis").textContent.includes("2"));
  });
  await test("web sample: two high findings", async () => {
    click($('[data-s="web"]'));
    assert.deepStrictEqual(sev(), ["high", "high"]);
    assert.ok($("#findings").textContent.includes("credential guessing"));
    assert.ok($("#findings").textContent.includes("known attack path"));
  });
  await test("clean sample: no findings message", async () => {
    click($('[data-s="clean"]'));
    assert.strictEqual($$("#findings .finding").length, 0);
    assert.ok($("#findings").textContent.includes("nothing suspicious"));
  });
  await test("threshold changes results precisely (3 -> 2 brute forces, 5 -> 1, 8 -> 0)", async () => {
    click($('[data-s="ssh"]'));
    const bf = () => (($("#findings").textContent.match(/brute_force/g)) || []).length;
    type($("#thr"), "3"); click($("#run")); assert.strictEqual(bf(), 2);
    type($("#thr"), "5"); click($("#run")); assert.strictEqual(bf(), 1);
    type($("#thr"), "8"); click($("#run")); assert.strictEqual(bf(), 0);
    assert.ok($("#findings").textContent.includes("possible_compromise"), "compromise must not depend on threshold");
    type($("#thr"), "5");
  });
  await test("invalid threshold shows a clear error", async () => {
    for (const bad of ["0", "-3", "abc", "", "5000"]) { type($("#thr"), bad); click($("#run")); assert.ok($("#err").textContent.includes("Threshold"), "for " + bad); }
    type($("#thr"), "5");
  });
  await test("empty input prompts", async () => { type($("#input"), ""); click($("#run")); assert.ok($("#err").textContent.toLowerCase().includes("paste")); });
  await test("unrecognised text -> friendly error, not a crash", async () => {
    type($("#input"), "hello world\nthis is not a log"); click($("#run"));
    assert.ok($("#err").textContent.includes("Could not recognise"));
    assert.ok($("#out").hidden);
  });
  await test("forcing the wrong type does not crash", async () => {
    type($("#input"), SAMPLE_WEB()); type($("#type"), "ssh"); click($("#run"));
    assert.ok(!$("#out").hidden); type($("#type"), "auto");
  });
  await test("HTML in a log line is shown as text, never injected", async () => {
    type($("#input"), '1.2.3.4 - - [29/Nov/2026:10:00:01 +0500] "GET /<img src=x onerror=alert(1)>.env HTTP/1.1" 404 1 "-" "ua"'); click($("#run"));
    assert.strictEqual($$("#findings img, #top img").length, 0);
  });
  await test("oversize input is rejected politely", async () => {
    type($("#input"), "a".repeat(5 * 1024 * 1024 + 10)); click($("#run"));
    assert.ok($("#err").textContent.includes("5 MB"));
  });
  await test("20,000-line log analyses quickly", async () => {
    const lines = []; for (let i = 0; i < 20000; i++) lines.push(`Nov 29 02:14:${String(i % 60).padStart(2, "0")} h sshd[1]: Failed password for u${i % 7} from 10.0.${i % 200}.${i % 250} port 1 ssh2`);
    type($("#input"), lines.join("\n")); const t = Date.now(); click($("#run"));
    assert.ok(Date.now() - t < 4000); assert.ok(!$("#out").hidden);
  });
  await test("page makes no network calls and stores nothing", async () => {
    const src = fs.readFileSync(path.join(__dirname, "..", "docs", "index.html"), "utf8") + fs.readFileSync(path.join(__dirname, "..", "docs", "loganalyzer.js"), "utf8");
    assert.ok(!/fetch\s*\(|XMLHttpRequest|sendBeacon|WebSocket|localStorage|sessionStorage|document\.cookie/.test(src));
  });
  await test("JS port matches Python reference on 204 golden cases (incl. 200 fuzzed logs)", async () => {
    const G = JSON.parse(fs.readFileSync(path.join(__dirname, "golden.json"), "utf8")); const bad = [];
    for (const c of G) {
      const r = window.LogAnalyzer.run(c.text, c.kind, c.threshold, 2026), e = c.expected;
      for (const k of ["kind", "total_events", "skipped_lines", "failed_logins", "successful_logins", "unique_attacker_ips", "unique_ips", "error"]) if ((r[k] ?? null) !== (e[k] ?? null)) bad.push(c.name + " " + k);
      if (JSON.stringify(r.findings) !== JSON.stringify(e.findings)) bad.push(c.name + " findings");
      if (JSON.stringify(r.top_ips) !== JSON.stringify(e.top_ips)) bad.push(c.name + " top_ips");
    }
    assert.strictEqual(bad.length, 0, bad.slice(0, 5).join("; "));
  });
  function SAMPLE_WEB() { return '1.2.3.4 - - [29/Nov/2026:10:00:01 +0500] "GET /.env HTTP/1.1" 404 1 "-" "ua"'; }
};
