import json
import os
import tempfile
import unittest

from agent_permission_lint import __version__
from agent_permission_lint.rules import RULES

from .helpers import CLEAN, FIXTURE_SECRETS, VULNERABLE, run_cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FixtureTests(unittest.TestCase):
    def test_clean_fixtures_have_no_findings(self):
        code, out, err = run_cli(CLEAN, "--format", "json")
        self.assertEqual(code, 0, out + err)
        data = json.loads(out)
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"]["files_scanned"], 5)

    def test_vulnerable_fixtures_trigger_every_rule(self):
        code, out, _ = run_cli(VULNERABLE, "--format", "json")
        self.assertEqual(code, 1)
        found = {f["rule_id"] for f in json.loads(out)["findings"]}
        self.assertEqual(found, {r.id for r in RULES})

    def test_directory_walk_finds_client_files(self):
        _, out, _ = run_cli(VULNERABLE, "--format", "json")
        files = {f["file"].split("vulnerable/", 1)[1] for f in json.loads(out)["findings"]}
        for name in ("claude_desktop_config.json", ".mcp.json", ".vscode/mcp.json", ".cursor/mcp.json",
                     "cline_mcp_settings.json", ".gemini/settings.json", "tools.json", "openai_tools.json"):
            self.assertIn(name, files)

    def test_secrets_never_printed(self):
        for fmt in ("text", "json", "sarif"):
            with self.subTest(fmt=fmt):
                _, out, err = run_cli(VULNERABLE, "--format", fmt)
                for secret in FIXTURE_SECRETS:
                    self.assertNotIn(secret, out + err)


class ExitCodeTests(unittest.TestCase):
    def test_fail_on_thresholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".mcp.json")
            with open(path, "w") as fh:
                json.dump({"mcpServers": {"a": {"command": "docker", "args": ["run", "-i", "img:1.0.0"]}}}, fh)
            self.assertEqual(run_cli(path)[0], 1)  # default: low
            self.assertEqual(run_cli(path, "--fail-on", "low")[0], 1)
            self.assertEqual(run_cli(path, "--fail-on", "medium")[0], 0)
            self.assertEqual(run_cli(path, "--fail-on", "none")[0], 0)
            self.assertEqual(run_cli(path, "--ignore", "APL004")[0], 0)
            code, out, _ = run_cli(path, "--min-severity", "medium")
            self.assertEqual(code, 0)
            self.assertIn("0 finding(s)", out)

    def test_parse_error_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, ".mcp.json")
            with open(path, "w") as fh:
                fh.write('{"mcpServers": {')
            code, out, _ = run_cli(path)
            self.assertEqual(code, 2)
            self.assertIn("invalid JSON", out)

    def test_findings_take_precedence_over_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = os.path.join(tmp, "a.mcp.json")
            with open(bad, "w") as fh:
                fh.write("{")
            self.assertEqual(run_cli(bad, os.path.join(VULNERABLE, ".mcp.json"))[0], 1)

    def test_usage_errors(self):
        self.assertEqual(run_cli()[0], 2)
        self.assertEqual(run_cli(CLEAN, "--ignore", "APL999")[0], 2)
        self.assertEqual(run_cli("/nonexistent/path/x.json")[0], 2)

    def test_unrecognised_explicit_file_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "package.json")
            with open(path, "w") as fh:
                json.dump({"name": "x", "version": "1.0.0"}, fh)
            code, out, _ = run_cli(path)
            self.assertEqual(code, 2)
            self.assertIn("no MCP server configuration", out)

    def test_walk_skips_node_modules_and_unknown_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "node_modules", "x"))
            bad = {"mcpServers": {"a": {"type": "http", "url": "http://mcp.example.com"}}}
            for rel in ("node_modules/x/.mcp.json", "random.json"):
                with open(os.path.join(tmp, rel), "w") as fh:
                    json.dump(bad, fh)
            code, out, _ = run_cli(tmp)
            self.assertEqual(code, 0, out)

    def test_output_file_and_list_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "out.sarif")
            code, out, _ = run_cli(VULNERABLE, "--format", "sarif", "-o", target)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            with open(target) as fh:
                self.assertEqual(json.load(fh)["version"], "2.1.0")
        code, out, _ = run_cli("--list-rules")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), len(RULES))


class SarifTests(unittest.TestCase):
    """Checks the properties GitHub code scanning requires or uses."""

    def setUp(self):
        _, out, _ = run_cli(VULNERABLE, "--format", "sarif")
        self.sarif = json.loads(out)
        self.run_ = self.sarif["runs"][0]

    def test_top_level(self):
        self.assertEqual(self.sarif["version"], "2.1.0")
        self.assertTrue(self.sarif["$schema"].endswith("sarif-schema-2.1.0.json"))
        driver = self.run_["tool"]["driver"]
        self.assertEqual(driver["name"], "agent-permission-lint")
        self.assertEqual(driver["version"], __version__)

    def test_rules(self):
        rules = self.run_["tool"]["driver"]["rules"]
        self.assertEqual([r["id"] for r in rules], [r.id for r in RULES])
        for rule in rules:
            with self.subTest(rule=rule["id"]):
                for key in ("shortDescription", "fullDescription", "help"):
                    self.assertTrue(rule[key]["text"])
                self.assertLessEqual(len(rule["shortDescription"]["text"]), 1024)
                self.assertLessEqual(len(rule["fullDescription"]["text"]), 1024)
                self.assertIn("security", rule["properties"]["tags"])
                self.assertLessEqual(len(rule["properties"]["tags"]), 20)
                score = float(rule["properties"]["security-severity"])
                self.assertTrue(0.0 < score <= 10.0)
                self.assertIn(rule["defaultConfiguration"]["level"], ("error", "warning", "note"))

    def test_results(self):
        results = self.run_["results"]
        self.assertTrue(results)
        rules = self.run_["tool"]["driver"]["rules"]
        fingerprints = set()
        for res in results:
            with self.subTest(rule=res["ruleId"], msg=res["message"]["text"]):
                self.assertEqual(rules[res["ruleIndex"]]["id"], res["ruleId"])
                self.assertTrue(res["message"]["text"])
                loc = res["locations"][0]["physicalLocation"]
                self.assertFalse(loc["artifactLocation"]["uri"].startswith("/"))
                region = loc["region"]
                for key in ("startLine", "startColumn", "endLine", "endColumn"):
                    self.assertGreaterEqual(region[key], 1)
                if region["endLine"] == region["startLine"]:
                    self.assertGreater(region["endColumn"], region["startColumn"])
                fp = res["partialFingerprints"]["agentPermissionLint/v1"]
                fingerprints.add((res["ruleId"], fp, res["message"]["text"]))
        self.assertEqual(len(fingerprints), len(results))


class DocsTests(unittest.TestCase):
    def read(self, *parts):
        with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
            return fh.read()

    def test_every_rule_documented(self):
        rules_md = self.read("docs", "rules.md")
        readme = self.read("README.md")
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertIn(f"## {rule.id}", rules_md)
                self.assertIn(rule.id, readme)
                for fw in rule.frameworks + rule.legacy_frameworks:
                    self.assertIn(fw.split("-Art")[0] if fw.startswith("EU") else fw, rules_md)

    def test_rules_doc_is_generated(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("gen_rules_doc", os.path.join(ROOT, "scripts", "gen_rules_doc.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(self.read("docs", "rules.md"), module.render(),
                         "docs/rules.md is out of date; run python3 scripts/gen_rules_doc.py")

    def test_contact_addresses(self):
        import re
        for name in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "pyproject.toml", "action.yml",
                     os.path.join("docs", "rules.md")):
            text = self.read(name)
            for addr in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b", text):
                self.assertIn(addr, ("hello@noxwarden.com", "security@noxwarden.com"), f"{name}: {addr}")


if __name__ == "__main__":
    unittest.main()
