#!/usr/bin/env python3
"""Loophole self-test: vulnerable fixtures must be caught, clean ones pass.

Run:  python3 tests/selftest.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCANNER = os.path.join(ROOT, "loophole.py")
FIX = os.path.join(HERE, "fixtures")


def scan(path, *extra):
    """Run the scanner, return (exit_code, parsed_json_findings)."""
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
        out = tmp.name
    try:
        cmd = [sys.executable, SCANNER, "scan", path,
               "--json", out, "--no-color"] + list(extra)
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
        with open(out) as fh:
            data = json.load(fh)
        return proc.returncode, data["findings"]
    finally:
        os.unlink(out)


def rule_ids(findings):
    return {f["rule_id"] for f in findings}


# rule -> fixtures that must trigger it (subset assertion: each listed rule
# must appear at least once in the fixture's findings)
EXPECTED = {
    "js_vuln.js": {"SEC001", "SQLI001", "AUTH001", "XSS001", "XSS002", "XSS003",
                   "CMD001", "EVAL001", "EVAL002", "JWT001", "CORS001", "TLS001",
                   "ERR001", "RAND001",
                   "PROTO001", "NOSQL001", "REDIR001", "JWT002", "UPL001",
                   "REDOS001", "LOG001", "ZIP001", "TLS002", "CRY005",
                   "LDAP001", "CSRF001", "HDR001"},
    "ts_vuln.ts": {"SQLI001", "SSRF001", "PATH001", "PATH002", "HDR001"},
    "py_vuln.py": {"SEC002", "SQLI002", "CMD002", "SSRF001", "TLS001",
                   "PATH001", "EVAL001", "RAND002", "CRY001", "CRY002",
                   "AUTH001", "DBG001",
                   "DESER001", "NOSQL001", "XXE001", "REDIR001", "ZIP001",
                   "CSRF001", "UPL001", "REDOS001", "JWT002", "TLS002",
                   "CRY005", "LOG001", "LDAP001", "HDR001"},
    "go_vuln.go": {"SQLI003", "CMD003", "CRY003", "CRY004", "RAND003",
                   "TLS004", "TLS002", "REDOS001", "LOG001"},
    "php_vuln.php": {"SEC001", "SQLI004", "XSS004", "CMD004", "EVAL001",
                     "CRY001", "SSRF001", "TLS001", "PATH001",
                     "DESER001", "XXE001", "REDIR001", "ZIP001", "UPL001",
                     "REDOS001", "TLS002", "CRY005", "LOG001", "LDAP001"},
    "mixed_vuln.py": {"SEC003", "SEC004", "SEC005", "PATH002", "CORS001",
                      "DBG001"},
    "v2_vuln.js": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "REDIR002", "XXE002", "XSS005", "DESER002"},
    "v2_vuln.py": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                   "CMP001", "DESER002"},
    "v2_vuln.php": {"SSTI001", "COOKIE001", "TLS003", "CORS002", "CRLF001",
                    "CMP001", "RAND004"},
    "v2_vuln.go": {"SSTI001", "CORS002", "CMP001"},
}

CLEAN = ["js_clean.js", "ts_clean.ts", "py_clean.py", "go_clean.go",
         "php_clean.php", "all_clean.js", "v2_clean.js", "v2_clean.py",
         "v2_clean.php", "v2_clean.go"]

# Rule x language firing matrix (issue #99). The EXPECTED lists above
# are subset assertions: they cannot notice when a rule stops firing for
# one language. PINNED_MATRIX is the full set of (rule_id, language)
# pairs that fire on at least one vulnerable fixture, measured
# 2026-12-03 against current main (261 of 300 supported pairs).
# EXEMPT_MATRIX lists the 39 supported pairs that never fire on any
# vulnerable fixture — no fixture exercises them yet. When a contributor
# adds coverage for an exempt pair, they move it to PINNED_MATRIX in the
# same PR; when a pinned pair stops firing, test_fixture_matrix_pinned
# fails and names it.
PINNED_MATRIX = {
    ("ASSERT001", "php"), ("AUTH001", "go"), ("AUTH001", "js"), ("AUTH001", "py"),
    ("BIND001", "rs"), ("CLEAR001", "rb"), ("CMD001", "js"), ("CMD002", "py"),
    ("CMD003", "go"), ("CMD004", "php"), ("CMD005", "rb"), ("CMD006", "cs"),
    ("CMD007", "rs"), ("CMP001", "go"), ("CMP001", "js"), ("CMP001", "php"),
    ("CMP001", "py"), ("COOKIE001", "js"), ("COOKIE001", "php"), ("COOKIE001", "py"),
    ("CORS001", "go"), ("CORS001", "js"), ("CORS001", "php"), ("CORS001", "py"),
    ("CORS002", "go"), ("CORS002", "js"), ("CORS002", "php"), ("CORS002", "py"),
    ("CRLF001", "js"), ("CRLF001", "php"), ("CRLF001", "py"), ("CRLF001", "rb"),
    ("CRY001", "cs"), ("CRY001", "go"), ("CRY001", "js"), ("CRY001", "php"),
    ("CRY001", "py"), ("CRY001", "rb"), ("CRY001", "rs"), ("CRY002", "cs"),
    ("CRY002", "go"), ("CRY002", "js"), ("CRY002", "php"), ("CRY002", "py"),
    ("CRY002", "rb"), ("CRY002", "rs"), ("CRY003", "cs"), ("CRY003", "go"),
    ("CRY003", "js"), ("CRY003", "php"), ("CRY003", "py"), ("CRY004", "go"),
    ("CRY004", "js"), ("CRY004", "php"), ("CRY004", "py"), ("CRY005", "go"),
    ("CRY005", "js"), ("CRY005", "php"), ("CRY005", "py"), ("CRY006", "cs"),
    ("CRY006", "go"), ("CRY006", "js"), ("CRY006", "php"), ("CRY006", "py"),
    ("CRY006", "rb"), ("CRY006", "rs"), ("CSRF001", "go"), ("CSRF001", "js"),
    ("CSRF001", "py"), ("DBG001", "go"), ("DBG001", "js"), ("DBG001", "php"),
    ("DBG001", "py"), ("DESER001", "js"), ("DESER001", "php"), ("DESER001", "py"),
    ("DESER002", "js"), ("DESER002", "py"), ("DESER003", "rb"), ("DESER004", "cs"),
    ("DISP001", "php"), ("DISP001", "rb"), ("DOS001", "go"), ("ERR001", "go"),
    ("ERR001", "js"), ("ERR001", "php"), ("ERR001", "py"), ("ERR001", "rb"),
    ("EVAL001", "go"), ("EVAL001", "js"), ("EVAL001", "php"), ("EVAL001", "py"),
    ("EVAL002", "js"), ("EVAL003", "php"), ("EVAL004", "rb"), ("EVAL005", "js"),
    ("EVAL006", "py"), ("EXC001", "js"), ("EXTRACT001", "js"), ("EXTRACT001", "py"),
    ("HDR001", "go"), ("HDR001", "js"), ("HDR001", "php"), ("HDR001", "py"),
    ("JWT001", "go"), ("JWT001", "js"), ("JWT001", "php"), ("JWT001", "py"),
    ("JWT002", "go"), ("JWT002", "js"), ("JWT002", "php"), ("JWT002", "py"),
    ("JWT002", "rb"), ("KUB001", "yaml"), ("KUB002", "yaml"), ("KUB003", "yaml"),
    ("KUB004", "yaml"), ("LDAP001", "js"), ("LDAP001", "php"), ("LDAP001", "py"),
    ("LDAP001", "rb"), ("LOG001", "go"), ("LOG001", "js"), ("LOG001", "php"),
    ("LOG001", "py"), ("LOG001", "rb"), ("MASS001", "rb"), ("NOSQL001", "go"),
    ("NOSQL001", "js"), ("NOSQL001", "php"), ("NOSQL001", "py"), ("PATH001", "go"),
    ("PATH001", "js"), ("PATH001", "php"), ("PATH001", "py"), ("PATH001", "rb"),
    ("PATH001", "rs"), ("PATH002", "go"), ("PATH002", "js"), ("PATH002", "php"),
    ("PATH002", "py"), ("PATH002", "rs"), ("PATH003", "py"), ("PERM001", "rs"),
    ("PPROF001", "go"), ("PROTO001", "js"), ("RAND001", "js"), ("RAND002", "py"),
    ("RAND003", "go"), ("RAND004", "php"), ("RAND005", "rb"), ("REDIR001", "go"),
    ("REDIR001", "js"), ("REDIR001", "php"), ("REDIR001", "py"), ("REDIR001", "rb"),
    ("REDIR002", "js"), ("REDOS001", "go"), ("REDOS001", "js"), ("REDOS001", "php"),
    ("REDOS001", "py"), ("REDOS001", "rb"), ("REDOS001", "rs"), ("REDOS002", "go"),
    ("REDOS002", "js"), ("REDOS002", "php"), ("REDOS002", "py"), ("SEC001", "cs"),
    ("SEC001", "go"), ("SEC001", "js"), ("SEC001", "php"), ("SEC001", "py"),
    ("SEC001", "rb"), ("SEC001", "rs"), ("SEC002", "cs"), ("SEC002", "go"),
    ("SEC002", "js"), ("SEC002", "php"), ("SEC002", "py"), ("SEC002", "rb"),
    ("SEC002", "rs"), ("SEC003", "go"), ("SEC003", "js"), ("SEC003", "php"),
    ("SEC003", "py"), ("SEC003", "rb"), ("SEC003", "rs"), ("SEC004", "go"),
    ("SEC004", "js"), ("SEC004", "php"), ("SEC004", "py"), ("SEC004", "rb"),
    ("SEC004", "rs"), ("SEC005", "go"), ("SEC005", "js"), ("SEC005", "php"),
    ("SEC005", "py"), ("SEC005", "rb"), ("SEC005", "rs"), ("SEC006", "rs"),
    ("SQLI001", "js"), ("SQLI002", "py"), ("SQLI003", "go"), ("SQLI004", "php"),
    ("SQLI005", "rb"), ("SQLI006", "cs"), ("SQLI007", "rs"), ("SSRF001", "go"),
    ("SSRF001", "js"), ("SSRF001", "php"), ("SSRF001", "py"), ("SSRF001", "rb"),
    ("SSTI001", "go"), ("SSTI001", "js"), ("SSTI001", "php"), ("SSTI001", "py"),
    ("TF001", "tf"), ("TF002", "tf"), ("TF003", "tf"), ("TF004", "tf"),
    ("TIMEOUT001", "py"), ("TLS001", "js"), ("TLS001", "php"), ("TLS001", "py"),
    ("TLS001", "rb"), ("TLS001", "rs"), ("TLS002", "go"), ("TLS002", "js"),
    ("TLS002", "php"), ("TLS002", "py"), ("TLS002", "rb"), ("TLS003", "js"),
    ("TLS003", "php"), ("TLS003", "py"), ("TLS003", "rb"), ("TLS004", "go"),
    ("TLS005", "cs"), ("TMO001", "go"), ("UPL001", "go"), ("UPL001", "js"),
    ("UPL001", "php"), ("UPL001", "py"), ("XPATH001", "js"), ("XPATH001", "php"),
    ("XPATH001", "py"), ("XSS001", "js"), ("XSS002", "js"), ("XSS003", "js"),
    ("XSS004", "php"), ("XSS005", "go"), ("XSS005", "js"), ("XSS006", "py"),
    ("XSS008", "cs"), ("XXE001", "php"), ("XXE001", "py"), ("XXE002", "js"),
    ("ZIP001", "go"), ("ZIP001", "js"), ("ZIP001", "php"), ("ZIP001", "py"),
    ("ZIP001", "rb"),
}

EXEMPT_MATRIX = {
    ("ASSERT001", "py"), ("BIND001", "go"), ("BIND001", "js"), ("BIND001", "php"),
    ("BIND001", "py"), ("BIND001", "rb"), ("CLEAR001", "go"), ("CLEAR001", "js"),
    ("CLEAR001", "php"), ("CLEAR001", "py"), ("DOCK001", "docker"), ("DOCK002", "docker"),
    ("DOCK003", "docker"), ("DOCK004", "docker"), ("DOCK005", "docker"), ("EXC001", "php"),
    ("EXC001", "py"), ("LS001", "js"), ("MSG001", "js"), ("PERM001", "go"),
    ("PERM001", "js"), ("PERM001", "php"), ("PERM001", "py"), ("PERM001", "rb"),
    ("SEC003", "cs"), ("SEC004", "cs"), ("SEC005", "cs"), ("SEC006", "cs"),
    ("SEC006", "go"), ("SEC006", "js"), ("SEC006", "php"), ("SEC006", "py"),
    ("SEC006", "rb"), ("SSH001", "go"), ("SSH001", "js"), ("SSH001", "php"),
    ("SSH001", "py"), ("SSH001", "rb"), ("XSS007", "rb"),
}



class TestFixtures(unittest.TestCase):
    def test_vulnerable_fixtures(self):
        for name, expected in EXPECTED.items():
            with self.subTest(fixture=name):
                code, findings = scan(os.path.join(FIX, name))
                got = rule_ids(findings)
                missing = expected - got
                self.assertFalse(
                    missing,
                    f"{name}: expected rules not fired: {sorted(missing)} "
                    f"(got {sorted(got)})")
                self.assertEqual(
                    code, 1,
                    f"{name}: exit code should be 1 (critical/high present)")

    def test_fixture_matrix_pinned(self):
        """The full (rule, language) firing matrix is pinned (issue #99):
        every pinned pair must still fire on the fixture corpus, no
        exempt pair may fire without being moved to PINNED_MATRIX, and
        PINNED_MATRIX + EXEMPT_MATRIX must cover the RULES registry
        exactly, so a new rule cannot slip in uncovered."""
        sys.path.insert(0, ROOT)
        import loophole
        # Every vulnerable fixture in the directory must be listed in
        # EXPECTED, so a fixture added without an EXPECTED entry cannot
        # escape the matrix scan. (custom_rule_vuln.py is scanned by the
        # custom-rule tests, not by this matrix test.)
        vuln_files = {f for f in os.listdir(FIX)
                      if "_vuln" in f and f != "custom_rule_vuln.py"}
        self.assertFalse(
            vuln_files - set(EXPECTED),
            f"vulnerable fixtures missing from EXPECTED: "
            f"{sorted(vuln_files - set(EXPECTED))}")
        fired = set()
        for name in EXPECTED:
            path = os.path.join(FIX, name)
            lang = loophole.detect_lang(path)
            _, findings = scan(path)
            fired |= {(f["rule_id"], lang) for f in findings}
        registry = {(rid, lang) for rid, langs, _ in loophole.RULES
                    for lang in langs}
        # Every fired pair must be in the registry, so unexpected scanner
        # output cannot pass unnoticed.
        unknown = fired - registry
        self.assertFalse(
            unknown,
            f"fired pairs not in RULES: {sorted(unknown)}")
        missing = PINNED_MATRIX - fired
        self.assertFalse(
            missing,
            f"pinned (rule, language) pairs stopped firing: "
            f"{sorted(missing)}")
        newly = fired & EXEMPT_MATRIX
        self.assertFalse(
            newly,
            f"exempt pairs now fire — move them to PINNED_MATRIX: "
            f"{sorted(newly)}")
        unlisted = registry - PINNED_MATRIX - EXEMPT_MATRIX
        self.assertFalse(
            unlisted,
            f"RULES pairs not listed in PINNED_MATRIX or "
            f"EXEMPT_MATRIX: {sorted(unlisted)}")
        stale = (PINNED_MATRIX | EXEMPT_MATRIX) - registry
        self.assertFalse(
            stale,
            f"pairs listed but no longer in RULES: {sorted(stale)}")

    def test_clean_fixtures(self):
        for name in CLEAN:
            with self.subTest(fixture=name):
                code, findings = scan(os.path.join(FIX, name))
                self.assertEqual(
                    findings, [],
                    f"{name}: clean fixture produced findings: "
                    f"{[(f['rule_id'], f['line']) for f in findings]}")
                self.assertEqual(code, 0, f"{name}: exit code should be 0")

    def test_sarif_output(self):
        with tempfile.NamedTemporaryFile(suffix=".sarif",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan",
                 os.path.join(FIX, "py_vuln.py"),
                 "--sarif", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                sarif = json.load(fh)
            self.assertEqual(sarif["version"], "2.1.0")
            results = sarif["runs"][0]["results"]
            self.assertTrue(results, "SARIF has no results")
            self.assertTrue(all("ruleId" in r for r in results))
        finally:
            os.unlink(out)

    def test_fix_dry_does_not_modify(self):
        target = os.path.join(FIX, "py_vuln.py")
        with open(target, "rb") as fh:
            before = fh.read()
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", target,
             "--fix-dry", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        with open(target, "rb") as fh:
            after = fh.read()
        self.assertEqual(before, after, "--fix-dry modified the file!")
        self.assertIn("---", proc.stdout,
                      "--fix-dry printed no diff suggestions")

    def test_rules_list(self):
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", "--rules", "."],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("62 rules total", proc.stdout)

    def test_no_rule_crashes(self):
        """Every rule function must run without raising (regression net for
        bad-regex crashes that scan_file would otherwise swallow)."""
        sys.path.insert(0, ROOT)
        import loophole
        bad = []
        for rule_id, langs, func in loophole.RULES:
            for lang in langs:
                ctx = loophole.Ctx("t." + lang, lang, ["x = 1"])
                try:
                    func(ctx)
                except Exception as exc:  # noqa: BLE001
                    bad.append((rule_id, lang, repr(exc)))
        self.assertFalse(bad, f"rules crashed: {bad}")

    def test_inline_suppression(self):
        sys.path.insert(0, ROOT)
        import loophole
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write('API_KEY = "sk-live-abcdef1234567890"  '
                      '# loophole: skip=SEC001\n')
            tmp.write('SECRET_KEY = "sk-live-abcdef1234567890"\n')
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            line1 = {f.rule_id for f in findings if f.line == 1}
            line2 = {f.rule_id for f in findings if f.line == 2}
            self.assertNotIn("SEC001", line1,
                             "suppression comment did not silence line 1")
            self.assertIn("SEC001", line2,
                          "unsuppressed twin line should still fire")
        finally:
            os.unlink(path)


    def test_ignore_suppression(self):
        """loophole:ignore (space and = forms, plus bare) silences rules."""
        sys.path.insert(0, ROOT)
        import loophole
        with tempfile.NamedTemporaryFile(
                suffix=".py", mode="w", delete=False) as tmp:
            tmp.write('API_KEY = "sk-live-abcdef1234567890"  '
                      '# loophole:ignore SEC001\n')
            tmp.write('API_SECRET = "sk-live-abcdef1234567890"  '
                      '# loophole:ignore=SEC001\n')
            tmp.write('AUTH_TOKEN = "sk-live-abcdef1234567890"  '
                      '# loophole:ignore\n')
            tmp.write('CLIENT_SECRET = "sk-live-abcdef1234567890"\n')
            path = tmp.name
        try:
            findings = loophole.scan_file(path)
            by_line = {}
            for f in findings:
                by_line.setdefault(f.line, set()).add(f.rule_id)
            for ln in (1, 2, 3):
                self.assertNotIn(
                    "SEC001", by_line.get(ln, set()),
                    f"loophole:ignore did not silence line {ln}")
            self.assertIn("SEC001", by_line.get(4, set()),
                          "unsuppressed line should still fire")
        finally:
            os.unlink(path)

    def test_config_file(self):
        """A .loophole.json can disable rules, override severities and
        exclude paths — picked up automatically from the scanned root."""
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
                fh.write('DB_PASSWORD = "hunter2hunter2"\n')
            with open(os.path.join(d, "skipme.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump({"disable": ["SEC002"],
                           "severity": {"SEC001": "medium"},
                           "exclude": ["skipme.py"]}, fh)
            code, findings = scan(d)
            ids = rule_ids(findings)
            self.assertIn("SEC001", ids)
            self.assertNotIn("SEC002", ids,
                             "config disable did not apply")
            self.assertTrue(
                all("skipme.py" not in f["path"] for f in findings),
                "config exclude did not apply")
            sec1 = [f for f in findings if f["rule_id"] == "SEC001"]
            self.assertTrue(
                all(f["severity"] == "medium" for f in sec1),
                "config severity override did not apply")
            self.assertEqual(code, 0,
                             "only-medium findings should exit 0")

    def test_severity_validation(self):
        """An unsupported --severity fails fast with a clean CLI error
        (no traceback), and a bad severity level in .loophole.json is
        ignored with a warning naming the rule — never a crash."""
        target = os.path.join(FIX, "py_vuln.py")
        proc = subprocess.run(
            [sys.executable, SCANNER, "scan", target,
             "--severity", "low", "--no-color"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(proc.returncode, 2,
                         "--severity low should be an argparse error")
        self.assertIn("invalid choice", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "app.py"), "w") as fh:
                fh.write('API_KEY = "sk-live-abcdef1234567890"\n')
            with open(os.path.join(d, ".loophole.json"), "w") as fh:
                json.dump({"severity": {"SEC001": "low",
                                        "SEC002": ["high"]}}, fh)
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", d, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertNotIn("Traceback", proc.stderr,
                             "bad config severity crashed the scan")
            self.assertIn("SEC001", proc.stderr,
                          "warning should name the offending rule id")
            self.assertIn("SEC002", proc.stderr,
                          "warning should name the offending rule id")

    def test_baseline_roundtrip(self):
        """--write-baseline records findings; --baseline then hides them."""
        target = os.path.join(FIX, "py_vuln.py")
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as tmp:
            base = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan", target,
                 "--write-baseline", base, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 0)
            with open(base) as fh:
                data = json.load(fh)
            self.assertTrue(data["entries"],
                            "baseline file has no entries")
            code, findings = scan(target, "--baseline", base)
            self.assertEqual(findings, [],
                             "baseline did not suppress known findings")
            self.assertEqual(code, 0)
        finally:
            os.unlink(base)

    def test_html_report(self):
        with tempfile.NamedTemporaryFile(suffix=".html",
                                         delete=False) as tmp:
            out = tmp.name
        try:
            proc = subprocess.run(
                [sys.executable, SCANNER, "scan",
                 os.path.join(FIX, "js_vuln.js"),
                 "--html", out, "--no-color"],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(proc.returncode, 1)
            with open(out) as fh:
                page = fh.read()
            self.assertIn("Loophole", page)
            self.assertIn("SEC001", page)
            self.assertNotIn("http://", page.replace(
                "http://www.w3.org", ""),
                "HTML report must not reference external assets")
        finally:
            os.unlink(out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
