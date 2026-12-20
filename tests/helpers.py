"""Shared helpers for the test suite."""

from __future__ import annotations

import io
import json
import os
import tempfile
from contextlib import redirect_stderr, redirect_stdout

from agent_permission_lint.checks import run_all
from agent_permission_lint.cli import main
from agent_permission_lint.loader import load_file

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")
VULNERABLE = os.path.join(FIXTURES, "vulnerable")
CLEAN = os.path.join(FIXTURES, "clean")

# Token-shaped strings that appear in the vulnerable fixtures. None of them is a
# real credential; tests assert that none is ever printed in full.
FIXTURE_SECRETS = [
    "ghp_EXAMPLE00000000000000000000000000000",
    "EXAMPLE-not-a-real-token-1234567890",
    "sk_test_EXAMPLE0000000000000000",
    "Example-Passw0rd-1234",
    "GOCSPX-EXAMPLE0000000000000000000",
    "Zq8vT3mK9xW2pL7nR4sY6bD1fH5jC0gAe",
]


def run_cli(*args: str) -> tuple:
    """Run the CLI in-process. Returns (exit_code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(args))
    return code, out.getvalue(), err.getvalue()


def lint_text(text: str, filename: str = ".mcp.json") -> list:
    """Lint a configuration given as a string; returns findings."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, filename)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        source, error = load_file(path, explicit=True)
        if error:
            raise AssertionError(error.message)
        return run_all([source])


def lint_obj(obj, filename: str = ".mcp.json") -> list:
    return lint_text(json.dumps(obj), filename)


def servers(**entries) -> dict:
    return {"mcpServers": entries}


def rule_ids(findings: list) -> set:
    return {f.rule_id for f in findings}
