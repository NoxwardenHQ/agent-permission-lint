"""Text, JSON and SARIF 2.1.0 reporters."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import __version__
from .rules import FRAMEWORKS, RULES, RULES_BY_ID, SARIF_LEVEL, SECURITY_SEVERITY

TOOL_NAME = "agent-permission-lint"
INFORMATION_URI = "https://github.com/NoxwardenHQ/agent-permission-lint"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def summarize(findings: list) -> dict:
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[RULES_BY_ID[f.rule_id].severity] += 1
    counts["total"] = len(findings)
    return counts


# --- text ---------------------------------------------------------------------------

def render_text(findings: list, errors: list, files_scanned: int, verbose_fix: bool = True) -> str:
    lines = []
    for f in findings:
        rule = RULES_BY_ID[f.rule_id]
        lines.append(f"{f.file}:{f.span.line}:{f.span.col}: {rule.severity.upper():6} {rule.id} {f.message}")
        if verbose_fix:
            lines.append(f"    fix: {rule.fix}")
    for e in errors:
        lines.append(f"{e.path}:{e.line}:{e.col}: ERROR  {e.message}")
    s = summarize(findings)
    if lines:
        lines.append("")
    noun = "file" if files_scanned == 1 else "files"
    lines.append(
        f"{s['total']} finding(s) in {files_scanned} {noun}: {s['high']} high, {s['medium']} medium, {s['low']} low"
        + (f"; {len(errors)} error(s)" if errors else "")
    )
    return "\n".join(lines) + "\n"


# --- JSON ---------------------------------------------------------------------------

def render_json(findings: list, errors: list, files_scanned: int) -> str:
    out = {
        "tool": {"name": TOOL_NAME, "version": __version__},
        "summary": dict(summarize(findings), files_scanned=files_scanned, errors=len(errors)),
        "findings": [
            {
                "rule_id": f.rule_id,
                "rule": RULES_BY_ID[f.rule_id].title,
                "severity": RULES_BY_ID[f.rule_id].severity,
                "message": f.message,
                "file": f.file,
                "line": f.span.line,
                "column": f.span.col,
                "end_line": f.span.end_line,
                "end_column": f.span.end_col,
                "server": f.server,
                "tool": f.tool,
                "frameworks": list(RULES_BY_ID[f.rule_id].frameworks),
                "frameworks_owasp_llm_2025": list(RULES_BY_ID[f.rule_id].legacy_frameworks),
                "fix": RULES_BY_ID[f.rule_id].fix,
                "help_uri": RULES_BY_ID[f.rule_id].help_uri,
                "fingerprint": fingerprint(f),
            }
            for f in findings
        ],
        "errors": [{"file": e.path, "line": e.line, "column": e.col, "message": e.message} for e in errors],
    }
    return json.dumps(out, indent=2, ensure_ascii=False) + "\n"


# --- SARIF --------------------------------------------------------------------------

def fingerprint(f) -> str:
    """Stable across runs and line moves; built from rule, file and JSON path only."""
    raw = "\x1f".join([f.rule_id, f.file, f.key])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def _artifact_uri(path: str) -> dict:
    if os.path.isabs(path):
        return {"uri": Path(path).as_uri()}
    return {"uri": path.replace(os.sep, "/")}


def _rule_descriptor(rule) -> dict:
    refs = "\n".join(f"- [{title}]({url})" for title, url in rule.all_references())
    markdown = (
        f"**{rule.id}: {rule.title}** (severity: {rule.severity})\n\n"
        f"{rule.rationale}\n\n**Fix.** {rule.fix}\n\n**References**\n\n{refs}\n"
    )
    tags = ["security"] + [fw.lower() for fw in rule.frameworks]
    return {
        "id": rule.id,
        "name": rule.name,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.rationale},
        "help": {"text": f"{rule.rationale} Fix: {rule.fix}", "markdown": markdown},
        "helpUri": rule.help_uri,
        "defaultConfiguration": {"level": SARIF_LEVEL[rule.severity]},
        "properties": {
            "tags": tags[:20],
            "precision": "medium",
            "problem.severity": {"high": "error", "medium": "warning", "low": "recommendation"}[rule.severity],
            "security-severity": SECURITY_SEVERITY[rule.severity],
            "frameworks": list(rule.frameworks),
            "frameworksOwaspLlm2025": list(rule.legacy_frameworks),
        },
    }


def render_sarif(findings: list, errors: list, files_scanned: int) -> str:
    rule_index = {rule.id: i for i, rule in enumerate(RULES)}
    results = []
    for f in findings:
        rule = RULES_BY_ID[f.rule_id]
        region = {"startLine": f.span.line, "startColumn": f.span.col, "endLine": max(f.span.end_line, f.span.line)}
        if region["endLine"] == f.span.line:
            region["endColumn"] = max(f.span.end_col, f.span.col + 1)
        else:
            region["endColumn"] = max(f.span.end_col, 1)
        result = {
            "ruleId": rule.id,
            "ruleIndex": rule_index[rule.id],
            "level": SARIF_LEVEL[rule.severity],
            "message": {"text": f.message},
            "locations": [{"physicalLocation": {"artifactLocation": _artifact_uri(f.file), "region": region}}],
            "partialFingerprints": {"agentPermissionLint/v1": fingerprint(f)},
        }
        props = {}
        if f.server:
            props["server"] = f.server
        if f.tool:
            props["tool"] = f.tool
        if props:
            result["properties"] = props
        results.append(result)
    notifications = [
        {
            "level": "error",
            "message": {"text": e.message},
            "locations": [{"physicalLocation": {"artifactLocation": _artifact_uri(e.path),
                                                "region": {"startLine": max(e.line, 1), "startColumn": max(e.col, 1)}}}],
        }
        for e in errors
    ]
    run = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": __version__,
                "semanticVersion": __version__,
                "informationUri": INFORMATION_URI,
                "rules": [_rule_descriptor(rule) for rule in RULES],
            }
        },
        "invocations": [{"executionSuccessful": not errors, "toolExecutionNotifications": notifications}],
        "columnKind": "unicodeCodePoints",
        "results": results,
        "properties": {"filesScanned": files_scanned},
    }
    sarif = {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


def frameworks_legend() -> dict:
    return {key: {"title": title, "url": url} for key, (title, url) in FRAMEWORKS.items()}
