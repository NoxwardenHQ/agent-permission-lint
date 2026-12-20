"""Regenerate docs/rules.md from agent_permission_lint/rules.py.

Usage: python3 scripts/gen_rules_doc.py [--check]
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from agent_permission_lint.rules import DETECTS, FRAMEWORKS, RULES  # noqa: E402

TARGET = os.path.join(ROOT, "docs", "rules.md")


def render() -> str:
    out = [
        "# Rules",
        "",
        "This file is generated from `agent_permission_lint/rules.py` by `scripts/gen_rules_doc.py`. "
        "Edit the catalogue, then regenerate.",
        "",
        "Severities: **high** findings are directly exploitable or expose credentials; **medium** findings widen "
        "what an agent can do or depend on; **low** findings are hardening. In SARIF output they map to the "
        "levels error, warning and note and to the GitHub security-severity scores 8.0, 5.5 and 3.0.",
        "",
        "Framework mappings are an aid to triage. They do not state that a configuration is or is not compliant "
        "with any framework or law. The primary OWASP mapping is the Top 10 for LLM Applications 2026; the "
        "equivalent 2025 identifiers are listed because the 2026 edition renumbered several entries. EU AI Act "
        "Articles 14 and 15 apply to high-risk AI systems as defined in the Act; they are listed where a finding "
        "concerns human oversight or cybersecurity of the system.",
        "",
        "| ID | Severity | Title | Frameworks |",
        "|----|----------|-------|------------|",
    ]
    for rule in RULES:
        fws = ", ".join(rule.frameworks)
        out.append(f"| [{rule.id}](#{rule.id.lower()}) | {rule.severity} | {rule.title} | {fws} |")
    out.append("")
    for rule in RULES:
        out += [
            f"## {rule.id}",
            "",
            f"**{rule.title}** - severity: {rule.severity} - SARIF name: `{rule.name}`",
            "",
            f"**What it checks.** {DETECTS[rule.id]}",
            "",
            f"**Why it matters.** {rule.rationale}",
            "",
            f"**Fix.** {rule.fix}",
            "",
            "**Mappings.** " + "; ".join(FRAMEWORKS[f][0] for f in rule.frameworks)
            + (". OWASP LLM Top 10 2025 equivalent: " + ", ".join(rule.legacy_frameworks) if rule.legacy_frameworks else "")
            + ".",
            "",
            "**References.**",
            "",
        ]
        out += [f"- [{title}]({url})" for title, url in rule.all_references()]
        out.append("")
    out += [
        "## Framework sources",
        "",
    ]
    out += [f"- `{key}`: [{title}]({url})" for key, (title, url) in FRAMEWORKS.items()]
    out.append("")
    return "\n".join(out)


def main() -> int:
    text = render()
    if "--check" in sys.argv[1:]:
        with open(TARGET, encoding="utf-8") as fh:
            if fh.read() != text:
                sys.stderr.write("docs/rules.md is out of date; run python3 scripts/gen_rules_doc.py\n")
                return 1
        return 0
    with open(TARGET, "w", encoding="utf-8") as fh:
        fh.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
