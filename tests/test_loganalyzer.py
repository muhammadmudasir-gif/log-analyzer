import contextlib, io, json, os, random, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import loganalyzer as la  # noqa: E402

S = os.path.join(os.path.dirname(__file__), "..", "samples")
def read(n): return open(os.path.join(S, n), encoding="utf-8").read()

def ssh_fail(ip, user="root", sec=0, invalid=False):
    iu = "invalid user " if invalid else ""
    return f"Nov 29 02:14:{sec:02d} h sshd[1]: Failed password for {iu}{user} from {ip} port 4000 ssh2"
def ssh_ok(ip, user="root", sec=59):
    return f"Nov 29 02:15:{sec:02d} h sshd[1]: Accepted password for {user} from {ip} port 4000 ssh2"
def types(r): return {f["type"] for f in r["findings"]}


class TestSSHDetections(unittest.TestCase):
    def test_brute_force_at_threshold(self):
        log = "\n".join(ssh_fail("1.2.3.4", sec=i) for i in range(5))
        self.assertIn("brute_force", types(la.run(log, "ssh", 5, 2026)))

    def test_below_threshold_not_flagged(self):
        log = "\n".join(ssh_fail("1.2.3.4", sec=i) for i in range(4))
        self.assertNotIn("brute_force", types(la.run(log, "ssh", 5, 2026)))

    def test_threshold_is_respected(self):
        log = "\n".join(ssh_fail("1.2.3.4", sec=i) for i in range(3))
        self.assertIn("brute_force", types(la.run(log, "ssh", 3, 2026)))

    def test_password_spray(self):
        log = "\n".join(ssh_fail("9.9.9.9", u, i) for i, u in enumerate(["a", "b", "c", "d"]))
        self.assertIn("password_spray", types(la.run(log, "ssh", 10, 2026)))

    def test_single_user_is_not_spray(self):
        log = "\n".join(ssh_fail("9.9.9.9", "root", i) for i in range(8))
        self.assertNotIn("password_spray", types(la.run(log, "ssh", 5, 2026)))

    def test_compromise_success_after_failures_is_critical(self):
        log = "\n".join([ssh_fail("5.5.5.5", "bob", i) for i in range(3)] + [ssh_ok("5.5.5.5", "bob")])
        r = la.run(log, "ssh", 5, 2026)
        self.assertIn("possible_compromise", types(r))
        self.assertEqual(r["findings"][0]["severity"], "critical")  # sorted first

    def test_success_BEFORE_failures_is_not_compromise(self):
        f = lambda mm, ss: f"Nov 29 02:{mm:02d}:{ss:02d} h sshd[1]: Failed password for bob from 5.5.5.5 port 1 ssh2"
        ok = "Nov 29 02:10:00 h sshd[1]: Accepted password for bob from 5.5.5.5 port 1 ssh2"
        log = "\n".join([ok] + [f(20, i) for i in range(3)])
        self.assertNotIn("possible_compromise", types(la.run(log, "ssh", 5, 2026)))

    def test_success_AFTER_failures_is_compromise_explicit_times(self):
        f = lambda mm, ss: f"Nov 29 02:{mm:02d}:{ss:02d} h sshd[1]: Failed password for bob from 5.5.5.5 port 1 ssh2"
        ok = "Nov 29 02:20:00 h sshd[1]: Accepted password for bob from 5.5.5.5 port 1 ssh2"
        log = "\n".join([f(10, i) for i in range(3)] + [ok])
        self.assertIn("possible_compromise", types(la.run(log, "ssh", 5, 2026)))

    def test_one_typo_then_success_is_not_compromise(self):
        log = ssh_fail("5.5.5.5", "bob", 1) + "\n" + ssh_ok("5.5.5.5", "bob")
        self.assertNotIn("possible_compromise", types(la.run(log, "ssh", 5, 2026)))

    def test_success_from_different_ip_not_linked(self):
        log = "\n".join([ssh_fail("5.5.5.5", "bob", i) for i in range(4)] + [ssh_ok("6.6.6.6", "bob")])
        self.assertNotIn("possible_compromise", types(la.run(log, "ssh", 5, 2026)))

    def test_invalid_users_probing(self):
        log = "\n".join(ssh_fail("7.7.7.7", u, i, invalid=True) for i, u in enumerate(["x", "y", "z"]))
        self.assertIn("invalid_users", types(la.run(log, "ssh", 10, 2026)))

    def test_invalid_user_line_format(self):
        line = "Nov 29 02:14:01 h sshd[9]: Invalid user guest from 4.4.4.4 port 22"
        ev, bad = la.parse_ssh([line], 2026)
        self.assertEqual((len(ev), bad, ev[0]["type"], ev[0]["user"]), (1, 0, "invalid", "guest"))

    def test_ipv6(self):
        r = la.run("\n".join(ssh_fail("2001:db8::bad:1", sec=i) for i in range(6)), "ssh", 5, 2026)
        self.assertEqual(r["findings"][0]["ip"], "2001:db8::bad:1")

    def test_clean_log_has_no_findings(self):
        self.assertEqual(la.run(ssh_ok("1.1.1.1"), "ssh", 5, 2026)["findings"], [])


class TestAccounting(unittest.TestCase):
    def test_events_plus_skipped_equals_nonempty_lines(self):
        for name, kind in [("auth.log", "ssh"), ("access.log", "web")]:
            text = read(name)
            n = len([l for l in text.splitlines() if l.strip()])
            r = la.run(text, kind, 5, 2026)
            self.assertEqual(r["total_events"] + r["skipped_lines"], n, name)

    def test_random_garbage_never_crashes_and_balances(self):
        rnd = random.Random(7)
        pool = ["", "   ", "sshd[", "Failed password for from port", "\x00\x01", "é" * 50, "a" * 5000,
                'x - - [bad] "GET" 999', "Nov 99 99:99:99 h sshd[1]: Failed password for u from 999.1.1.1 port 1",
                ssh_fail("1.2.3.4"), ssh_ok("1.2.3.4"), "Invalid user  from 1.2.3.4"]
        for _ in range(200):
            lines = [rnd.choice(pool) for _ in range(rnd.randint(0, 30))]
            text = "\n".join(lines)
            r = la.run(text, "ssh", 5, 2026)
            n = len([l for l in lines if l.strip()])
            self.assertEqual(r["total_events"] + r["skipped_lines"], n)

    def test_bad_ip_is_skipped_not_trusted(self):
        ev, bad = la.parse_ssh([ssh_fail("999.999.1.1")], 2026)
        self.assertEqual((len(ev), bad), (0, 1))

    def test_bad_timestamp_does_not_crash(self):
        line = "Feb 30 99:99:99 h sshd[1]: Failed password for u from 1.2.3.4 port 1 ssh2"
        ev, bad = la.parse_ssh([line], 2026)
        self.assertEqual(len(ev), 1)
        self.assertIsNone(ev[0]["time"])

    def test_empty_input(self):
        r = la.run("", "auto", 5, 2026)
        self.assertEqual(r["kind"], "unknown")
        self.assertEqual(r["findings"], [])

    def test_leap_day(self):
        line = "Feb 29 01:00:00 h sshd[1]: Failed password for u from 1.2.3.4 port 1 ssh2"
        self.assertIsNotNone(la.parse_ssh([line], 2028)[0][0]["time"])
        self.assertIsNone(la.parse_ssh([line], 2027)[0][0]["time"])


class TestWeb(unittest.TestCase):
    def line(self, ip, path, status, method="GET"):
        return f'{ip} - - [29/Nov/2026:10:00:01 +0500] "{method} {path} HTTP/1.1" {status} 10 "-" "ua"'

    def test_attack_paths(self):
        for path in ["/.env", "/wp-login.php", "/../../etc/passwd", "/phpmyadmin/", "/.git/config", "/x?id=1 union select 1",
                     "/a/%2e%2e/b", "/?q=<script>alert(1)</script>", "/shell.php", "/.aws/credentials"]:
            r = la.run(self.line("8.8.4.4", path.replace(" ", "%20"), 404), "web", 5)
            self.assertIn("attack_paths", types(r), path)

    def test_normal_traffic_clean(self):
        log = "\n".join(self.line("8.8.4.4", p, 200) for p in ["/", "/about", "/css/app.css", "/img/logo.png"])
        self.assertEqual(la.run(log, "web", 5)["findings"], [])

    def test_web_brute_force_401(self):
        log = "\n".join(self.line("8.8.4.4", "/login", 401, "POST") for _ in range(5))
        self.assertIn("web_brute_force", types(la.run(log, "web", 5)))

    def test_scanning_many_404(self):
        log = "\n".join(self.line("8.8.4.4", f"/p{i}", 404) for i in range(12))
        self.assertIn("scanning", types(la.run(log, "web", 5)))

    def test_ipv6_client(self):
        ev, _ = la.parse_web([self.line("2001:db8::1", "/", 200)])
        self.assertEqual(ev[0]["ip"], "2001:db8::1")

    def test_malformed_lines_skipped(self):
        ev, bad = la.parse_web(["garbage", "", self.line("1.2.3.4", "/", 200), '1.2.3.4 - - [x] "GET"'])
        self.assertEqual((len(ev), bad), (1, 2))


class TestDetectionAndCLI(unittest.TestCase):
    def test_autodetect(self):
        self.assertEqual(la.detect_type(read("auth.log").splitlines()), "ssh")
        self.assertEqual(la.detect_type(read("access.log").splitlines()), "web")
        self.assertEqual(la.detect_type(["hello world"]), "unknown")

    def run_cli(self, argv, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        old = sys.stdin
        if stdin is not None: sys.stdin = io.StringIO(stdin)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = la.main(argv)
        finally:
            sys.stdin = old
        return code, out.getvalue(), err.getvalue()

    def test_exit_1_when_high_findings(self):
        self.assertEqual(self.run_cli([os.path.join(S, "auth.log"), "--year", "2026"])[0], 1)

    def test_exit_0_when_clean(self):
        self.assertEqual(self.run_cli(["-"], stdin=ssh_ok("1.1.1.1"))[0], 0)

    def test_json_output_is_valid(self):
        _, out, _ = self.run_cli([os.path.join(S, "auth.log"), "--year", "2026", "--json"])
        d = json.loads(out)
        self.assertEqual(d["findings"][0]["type"], "possible_compromise")

    def test_missing_file(self):
        code, _, err = self.run_cli(["/no/such/file.log"])
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_unknown_format_exit_2(self):
        code, _, err = self.run_cli(["-"], stdin="just some text\nmore text")
        self.assertEqual(code, 2)
        self.assertIn("recognise", err)

    def test_bad_threshold(self):
        self.assertEqual(self.run_cli(["-", "--threshold", "0"], stdin="x")[0], 2)

    def test_binary_file_does_not_crash(self):
        with tempfile.NamedTemporaryFile(delete=False, suffix=".log") as f:
            f.write(bytes(range(256)) * 20)
        try:
            self.assertEqual(self.run_cli([f.name])[0], 2)
        finally:
            os.unlink(f.name)

    def test_large_log_is_fast(self):
        import time
        text = "\n".join(ssh_fail(f"10.0.{i % 200}.{i % 250}", "u", i % 60) for i in range(30000))
        t = time.time(); r = la.run(text, "ssh", 5, 2026)
        self.assertLess(time.time() - t, 5)
        self.assertEqual(r["total_events"], 30000)


if __name__ == "__main__":
    unittest.main()


class TestDeterministicReport(unittest.TestCase):
    def test_top_ips_do_not_depend_on_line_order(self):
        a = [ssh_fail("9.9.9.9", sec=i) for i in range(3)] + [ssh_fail("1.1.1.1", sec=10 + i) for i in range(3)]
        b = list(reversed(a))
        ra, rb = la.run("\n".join(a), "ssh", 99, 2026), la.run("\n".join(b), "ssh", 99, 2026)
        self.assertEqual(ra["top_ips"], rb["top_ips"])
        self.assertEqual([t["ip"] for t in ra["top_ips"]], ["1.1.1.1", "9.9.9.9"])  # tie -> alphabetical

    def test_top_n_helper(self):
        self.assertEqual(la.top_n({"b": 2, "a": 2, "c": 5}), [("c", 5), ("a", 2), ("b", 2)])
