#!/usr/bin/env python3
"""Loophalt Agent — an AI-agent orchestration layer on top of Loophalt.

Loophalt (the scanner) finds vulnerabilities. This agent wraps it in the
workflow an engineer (or a coding agent) actually follows:

    scan  ->  triage by priority  ->  explain  ->  "fix first" action plan

It runs the scanner as a subprocess, reads its machine-readable JSON
report, groups the findings by priority band (P1 -> P4) and severity,
and prints a fix-first plan built from the scanner's OWN why-it-matters
and fix text. With --report it also writes a Markdown triage report.

What this agent is NOT: it contains no language model and never pretends
to. Explanations today are the scanner's built-in, human-written rule
text. `explain_finding()` below has a clearly marked hook where a real
LLM call can be plugged in later (see LOOPHALT_LLM_KEY); until that
plug-in exists, the built-in text is used — online or offline, the
output is identical and honest about its source.

Zero dependencies: Python 3.8+ standard library only, same promise as
the scanner itself.

Usage:
    python3 loophalt_agent.py <path> [--scanner PATH] [--report FILE.md]
    python3 loophalt_agent.py --explain RULEID [--scanner PATH]

Exit code mirrors the scanner: 1 when any critical/high finding
survives, 0 when the scan is clean at that level, 2 when the agent
itself could not run the scan.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

AGENT_VERSION = "0.1.0"

BANDS = ("P1", "P2", "P3", "P4")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}
# Fallback score when a finding carries no priority fields at all:
# the scanner's own severity bases (critical 70 / high 50 / medium 30).
SEVERITY_BASE = {"critical": 70, "high": 50, "medium": 30}


# ---------------------------------------------------------------------------
# Scanner discovery + execution
# ---------------------------------------------------------------------------

def find_scanner(explicit=None):
    """Locate loophalt.py: explicit --scanner, then next to this agent,
    then the known dev checkout. Returns an absolute path or None."""
    candidates = []
    if explicit:
        candidates.append(explicit)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "loophalt.py"))
    candidates.append(os.path.expanduser(
        "~/workspace/loophalt-build/loophalt.py"))
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return os.path.abspath(cand)
    return None


def run_scan(scanner, target, severity=None):
    """Run `loophalt.py scan <target> --json <tmp>` and return the
    parsed report dict. The scanner exits 1 when critical/high findings
    exist — that is a result, not a failure of the run."""
    fd, tmp_json = tempfile.mkstemp(prefix="loophalt-agent-",
                                    suffix=".json")
    os.close(fd)
    cmd = [sys.executable, scanner, "scan", target,
           "--json", tmp_json, "--no-color"]
    if severity:
        cmd += ["--severity", severity]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        with open(tmp_json, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        sys.stderr.write(
            "loophalt-agent: scanner did not produce a readable JSON "
            f"report ({exc}).\nCommand: {' '.join(cmd)}\n")
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        return None
    finally:
        try:
            os.unlink(tmp_json)
        except OSError:
            pass
    if not isinstance(data, dict) or "findings" not in data:
        sys.stderr.write("loophalt-agent: JSON report has no "
                         "'findings' list — unexpected scanner output.\n")
        return None
    return data


def run_explain(scanner, rule_id):
    """`--explain` mode: relay the scanner's own rule write-up."""
    cmd = [sys.executable, scanner, "scan", "--explain", rule_id]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


# ---------------------------------------------------------------------------
# Explanation — the LLM plug-in point
# ---------------------------------------------------------------------------

def explain_finding(finding):
    """Return a plain-language explanation for one finding.

    TODAY: the scanner's built-in `why` text — human-written per rule,
    deterministic, works fully offline.

    LLM HOOK (not yet implemented — deliberately): if the environment
    variable LOOPHALT_LLM_KEY is set, a future version may send the
    finding's rule_id / why / snippet / taint data to an LLM and return
    a richer, code-specific explanation, falling back to the built-in
    text on any error. Until that plug-in is written, this function
    NEVER fakes an AI call: the key is detected only so the report can
    state honestly that the plug-in is not active yet.
    """
    why = (finding.get("why") or "").strip()
    if os.environ.get("LOOPHALT_LLM_KEY"):
        # TODO(llm-plugin): real provider call goes here. Do not stub
        # a fake "AI" answer — fall through to the built-in text.
        pass
    return why


def llm_status_line():
    if os.environ.get("LOOPHALT_LLM_KEY"):
        return ("LOOPHALT_LLM_KEY is set, but the LLM plug-in is not "
                "implemented yet — explanations below are the scanner's "
                "built-in rule text.")
    return ("Explanations: the scanner's built-in rule text "
            "(offline; no LLM configured).")


# ---------------------------------------------------------------------------
# Triage: group by priority band, then severity
# ---------------------------------------------------------------------------

def finding_band(finding):
    """Priority band for a finding, defensively: prefer the scanner's
    own `priority_band`, derive it from `priority` if needed, and fall
    back to the severity base score."""
    band = finding.get("priority_band")
    if band in BANDS:
        return band
    score = finding.get("priority")
    if not isinstance(score, (int, float)):
        score = SEVERITY_BASE.get(finding.get("severity"), 0)
    if score >= 80:
        return "P1"
    if score >= 60:
        return "P2"
    if score >= 40:
        return "P3"
    return "P4"


def finding_sort_key(finding):
    return (
        SEVERITY_ORDER.get(finding.get("severity"), 99),
        -(finding.get("priority") or 0),
        finding.get("path") or "",
        finding.get("line") or 0,
    )


def triage(findings):
    """Group findings into {band: [findings sorted worst-first]}."""
    groups = {band: [] for band in BANDS}
    for finding in findings:
        groups[finding_band(finding)].append(finding)
    for band in BANDS:
        groups[band].sort(key=finding_sort_key)
    return groups


# ---------------------------------------------------------------------------
# Terminal plan
# ---------------------------------------------------------------------------

def _finding_block(finding, index=None):
    rule = finding.get("rule_id") or "?"
    title = finding.get("title") or ""
    path = finding.get("path") or "?"
    line = finding.get("line") or "?"
    sev = finding.get("severity") or "?"
    score = finding.get("priority")
    head = f"[{rule}] {title} ({sev}"
    if isinstance(score, (int, float)):
        head += f", priority {score}"
    head += ")"
    lines = [head, f"    at {path}:{line}"]
    snippet = (finding.get("snippet") or "").strip()
    if snippet:
        lines.append(f"    > {snippet}")
    why = explain_finding(finding)
    if why:
        lines.append(f"    why: {why}")
    taint = finding.get("taint_flow")
    if taint:
        lines.append(f"    taint: {taint}")
    fix = (finding.get("fix") or "").strip()
    if fix:
        lines.append(f"    fix: {fix}")
    return lines


def print_plan(data, groups, target):
    findings = data.get("findings") or []
    summary = data.get("summary") or {}
    version = data.get("version") or "?"
    total = len(findings)
    print(f"Loophalt Agent {AGENT_VERSION} — triage of {target}")
    print(f"Scanner: loophalt {version} · {total} finding(s) · "
          f"critical {summary.get('critical', 0)}, "
          f"high {summary.get('high', 0)}, "
          f"medium {summary.get('medium', 0)}")
    print(llm_status_line())
    if total == 0:
        print("\nClean scan — no findings. Nothing to fix.")
        return
    print("\n================ FIX FIRST ================")
    urgent = groups["P1"] + groups["P2"]
    if not urgent:
        print("(no P1/P2 findings — work through P3/P4 below in order)")
    for band in ("P1", "P2"):
        for finding in groups[band]:
            print()
            print(f"--- {band} " + "-" * 34)
            for line in _finding_block(finding):
                print(line)
    rest = groups["P3"] + groups["P4"]
    if rest:
        print("\n---------------- Also found ----------------")
        for band in ("P3", "P4"):
            for finding in groups[band]:
                print(f"{band} [{finding.get('rule_id') or '?'}] "
                      f"{finding.get('title') or ''} "
                      f"({finding.get('severity') or '?'}) — "
                      f"{finding.get('path') or '?'}:"
                      f"{finding.get('line') or '?'}")
    print("\nFix the P1 items first, re-scan, and work down the list. "
          "One finding at a time; prove each fix with a re-scan.")


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------

def build_report(data, groups, target):
    findings = data.get("findings") or []
    summary = data.get("summary") or {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = []
    out.append("# Loophalt Agent — Triage Report")
    out.append("")
    out.append(f"- Target: `{target}`")
    out.append(f"- Generated: {now} by loophalt-agent {AGENT_VERSION} "
               f"(scanner loophalt {data.get('version') or '?'})")
    out.append(f"- {llm_status_line()}")
    out.append("")
    out.append("## Summary")
    out.append("")
    out.append("| Severity | Count |")
    out.append("|---|---|")
    for sev in ("critical", "high", "medium"):
        out.append(f"| {sev} | {summary.get(sev, 0)} |")
    out.append(f"| **total** | **{len(findings)}** |")
    out.append("")
    out.append("| Priority band | Count |")
    out.append("|---|---|")
    for band in BANDS:
        out.append(f"| {band} | {len(groups[band])} |")
    out.append("")
    if not findings:
        out.append("Clean scan — no findings. Nothing to fix.")
        out.append("")
        return "\n".join(out)
    for band, heading in (("P1", "## P1 — fix first"),
                          ("P2", "## P2 — fix next")):
        if not groups[band]:
            continue
        out.append(heading)
        out.append("")
        for i, finding in enumerate(groups[band], 1):
            out.append(f"### {i}. [{finding.get('rule_id') or '?'}] "
                       f"{finding.get('title') or ''}")
            out.append("")
            out.append(f"- Severity: {finding.get('severity') or '?'}"
                       + (f" · Priority: {finding.get('priority')}"
                          if isinstance(finding.get('priority'),
                                        (int, float)) else "")
                       + (f" · {finding.get('cwe')}"
                          if finding.get('cwe') else ""))
            out.append(f"- Location: `{finding.get('path') or '?'}:"
                       f"{finding.get('line') or '?'}`")
            snippet = (finding.get('snippet') or "").strip()
            if snippet:
                out.append(f"- Code: `{snippet}`")
            why = explain_finding(finding)
            if why:
                out.append(f"- Why it matters: {why}")
            if finding.get('taint_flow'):
                out.append(f"- Taint flow: {finding.get('taint_flow')}")
            trace = finding.get('taint_trace') or []
            for hop in trace:
                if isinstance(hop, dict):
                    out.append(f"  - line {hop.get('line')}: "
                               f"{hop.get('step')}")
            fix = (finding.get('fix') or "").strip()
            if fix:
                out.append(f"- Fix: {fix}")
            out.append("")
    rest = groups["P3"] + groups["P4"]
    if rest:
        out.append("## P3 / P4 — remaining findings")
        out.append("")
        out.append("| Band | Rule | Severity | Location | Title |")
        out.append("|---|---|---|---|---|")
        for band in ("P3", "P4"):
            for finding in groups[band]:
                out.append(
                    f"| {band} | {finding.get('rule_id') or '?'} "
                    f"| {finding.get('severity') or '?'} "
                    f"| {finding.get('path') or '?'}:"
                    f"{finding.get('line') or '?'} "
                    f"| {finding.get('title') or ''} |")
        out.append("")
    out.append("---")
    out.append("Fix P1 first, re-scan after each fix, and work down. "
               "Every claim in this report comes from the scanner's "
               "JSON output of this run.")
    out.append("")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="loophalt-agent",
        description="Agent layer over the Loophalt scanner: scan, "
                    "triage by priority, explain, and produce a "
                    "fix-first action plan.")
    parser.add_argument("path", nargs="?", metavar="path",
                        help="file or directory to scan "
                             "(not needed with --explain)")
    parser.add_argument("--scanner", metavar="PATH", default=None,
                        help="path to loophalt.py (default: next to "
                             "this agent, then "
                             "~/workspace/loophalt-build/loophalt.py)")
    parser.add_argument("--report", metavar="FILE.md", default=None,
                        help="also write a Markdown triage report")
    parser.add_argument("--explain", metavar="RULEID", default=None,
                        help="print the scanner's write-up for one "
                             "rule ID and exit")
    parser.add_argument("--severity",
                        choices=("critical", "high", "medium"),
                        default=None,
                        help="minimum severity to pass to the scanner "
                             "(default: medium = all)")
    args = parser.parse_args(argv)

    scanner = find_scanner(args.scanner)
    if scanner is None:
        sys.stderr.write(
            "loophalt-agent: could not find loophalt.py. Pass "
            "--scanner PATH, or place loophalt.py next to this agent.\n")
        return 2

    if args.explain:
        return run_explain(scanner, args.explain)

    if not args.path:
        parser.error("a scan target path is required "
                     "(or use --explain RULEID)")
    if not os.path.exists(args.path):
        sys.stderr.write(f"loophalt-agent: no such path: {args.path}\n")
        return 2

    data = run_scan(scanner, args.path, severity=args.severity)
    if data is None:
        return 2

    groups = triage(data.get("findings") or [])
    print_plan(data, groups, args.path)

    if args.report:
        report = build_report(data, groups, args.path)
        with open(args.report, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"\nMarkdown report written to {args.report}")

    findings = data.get("findings") or []
    if any(f.get("severity") in ("critical", "high") for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
