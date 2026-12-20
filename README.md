# agent-permission-lint

A static linter for AI-agent tool configurations. It reads MCP server configurations and tool manifests and reports
excessive agency and supply-chain risks before an agent goes live: plaintext secrets, unpinned packages, unencrypted
remote servers, filesystem grants that reach the whole disk, shell access, high-impact tools without human approval,
tool-description poisoning, hidden Unicode and name shadowing.

It is a single Python package with no dependencies outside the standard library. It produces text, JSON and SARIF
2.1.0 output and ships as a GitHub Action that uploads results to code scanning.

## Why

An agent can do whatever its tools allow, and the tool configuration is usually the only place where that is written
down. A configuration that grants `/` to a filesystem server, runs `npx -y some-server` without a version, or
auto-approves a `delete_*` tool gives a prompt-injected or mistaken agent more reach than the task needs. These
problems are visible in the configuration file itself, so they can be found in review and in CI, before the agent
runs.

## Supported inputs

| Client or format | File | Shape |
|---|---|---|
| Claude Desktop | `claude_desktop_config.json` | `mcpServers` |
| Claude Code | `.mcp.json` (project scope); `~/.claude.json` when passed explicitly | `mcpServers`, including nested `projects.*.mcpServers` |
| Cursor | `.cursor/mcp.json` | `mcpServers` |
| VS Code | `.vscode/mcp.json` | `servers` and `inputs`, JSON with comments and trailing commas |
| Cline | `cline_mcp_settings.json` | `mcpServers` with `autoApprove` |
| Gemini CLI | `.gemini/settings.json` | `mcpServers` with `trust` |
| Any other client | any JSON file passed explicitly | any object with an `mcpServers` key, or a `servers` object whose entries have `command` or `url` |
| MCP tool manifests | `tools.json`, `*.tools.json`, `*_tools.json`, `*-tools.json`, or any file passed explicitly | `tools/list` results (`{"tools": [...]}`, with or without a JSON-RPC `result` wrapper) |
| OpenAI tool definitions | as above | Chat Completions (`{"type": "function", "function": {...}}`), Responses API (flat `{"type": "function", "name": ...}`), legacy `functions` arrays |
| Anthropic tool definitions | as above | `{"name", "description", "input_schema"}` |

When a directory is given, it is walked recursively for the file names above. `.git`, `node_modules`, virtual
environments and build directories are skipped, as are symbolic links. Files passed explicitly are always read.

## Quick start

Python 3.10 or later. No installation is needed:

```sh
git clone https://github.com/NoxwardenHQ/agent-permission-lint
cd agent-permission-lint
python3 -m agent_permission_lint path/to/project
```

Or install it as a command:

```sh
pip install .
agent-permission-lint path/to/project --format sarif --output results.sarif
```

Usage:

```text
python3 -m agent_permission_lint PATH... [--format text|json|sarif] [--fail-on low|medium|high|none]
                                         [--ignore RULE_IDS] [--min-severity low|medium|high]
                                         [--output FILE] [--no-fix] [--list-rules]
```

| Option | Meaning |
|---|---|
| `--format` | `text` (default), `json` or `sarif` (SARIF 2.1.0) |
| `--fail-on` | exit with 1 when a finding of this severity or higher exists; default `low`; `none` never fails on findings |
| `--ignore` | comma-separated rule IDs to skip; repeatable |
| `--min-severity` | do not report findings below this severity |
| `--output` | write the report to a file instead of standard output |
| `--no-fix` | text format: omit the fix line under each finding |
| `--list-rules` | print the rule catalogue |

Exit codes: `0` no finding at or above `--fail-on`; `1` at least one such finding; `2` usage error, or an input could
not be read or parsed (findings take precedence over parse errors).

The linter only reads the files it is given. It does not start servers, contact registries or make network requests.

## Example output

Run against `tests/fixtures/vulnerable/claude_desktop_config.json` with `--no-fix`:

```text
tests/fixtures/vulnerable/claude_desktop_config.json:5:22: MEDIUM APL003 Server 'filesystem' starts package '@modelcontextprotocol/server-filesystem' via npx with no version
tests/fixtures/vulnerable/claude_desktop_config.json:5:65: HIGH   APL007 Server 'filesystem' is given access to the filesystem root ('/')
tests/fixtures/vulnerable/claude_desktop_config.json:5:70: HIGH   APL007 Server 'filesystem' is given access to a credential directory ('~/.ssh')
tests/fixtures/vulnerable/claude_desktop_config.json:9:22: MEDIUM APL003 Server 'github' starts package '@modelcontextprotocol/server-github@latest' via npx with floating tag 'latest'
tests/fixtures/vulnerable/claude_desktop_config.json:11:41: HIGH   APL001 Plaintext GitHub token in 'env/GITHUB_PERSONAL_ACCESS_TOKEN' in server 'github': ghp_...[40 chars]
tests/fixtures/vulnerable/claude_desktop_config.json:12:28: MEDIUM APL016 Server 'github' enables broad toolsets ('GITHUB_TOOLSETS=all')
tests/fixtures/vulnerable/claude_desktop_config.json:15:5: HIGH   APL008 Server 'shell' appears to provide shell or command execution (matched 'shell'); restrict it and require approval for every call
tests/fixtures/vulnerable/claude_desktop_config.json:17:16: MEDIUM APL003 Server 'shell' starts package 'mcp-shell-server' via uvx with no version
tests/fixtures/vulnerable/claude_desktop_config.json:22:30: HIGH   APL009 Server 'postgres' runs a container with --privileged
tests/fixtures/vulnerable/claude_desktop_config.json:23:15: HIGH   APL009 Server 'postgres' runs a container with the Docker socket mounted
tests/fixtures/vulnerable/claude_desktop_config.json:24:15: HIGH   APL007 Server 'postgres' mounts the filesystem root ('/') into the container
tests/fixtures/vulnerable/claude_desktop_config.json:25:23: MEDIUM APL016 Server 'postgres' passes every variable from '.env' to the container (--env-file)
tests/fixtures/vulnerable/claude_desktop_config.json:26:9: MEDIUM APL003 Server 'postgres' starts image 'mcp/postgres' via docker run with no tag (defaults to 'latest')
tests/fixtures/vulnerable/claude_desktop_config.json:27:9: HIGH   APL001 Plaintext password in URL in 'args/11' in server 'postgres': ...[21 chars]
tests/fixtures/vulnerable/claude_desktop_config.json:27:9: MEDIUM APL016 Server 'postgres' connects to a database as privileged user 'postgres'
tests/fixtures/vulnerable/claude_desktop_config.json:32:22: MEDIUM APL003 Server 'installer' starts package 'mcp-tools' via pip install with no version
tests/fixtures/vulnerable/claude_desktop_config.json:32:22: HIGH   APL005 Server 'installer' pipes a download into an interpreter at launch

17 finding(s) in 1 file: 9 high, 8 medium, 0 low
```

Secrets are never printed in full: a finding shows at most a public format prefix (such as `ghp_`) and the length.
Without `--no-fix`, each finding is followed by a one-line fix. `--format json` adds the rule title, severity,
framework mappings, end positions and a stable fingerprint for each finding.

## Rules

| ID | Severity | Finds |
|---|---|---|
| APL001 | high | Plaintext secrets in env, headers, args, URLs and auth blocks (known key formats and secret-named fields) |
| APL002 | medium | High-entropy literals that may be secrets |
| APL003 | medium | Unpinned packages: `npx -y pkg`, `uvx pkg`, `pipx run`, `pip install` without `==`, git sources without a commit, images without a tag or with `latest` |
| APL004 | low | Container images pinned by tag but not by digest |
| APL005 | high | Launch commands that pipe a download into a shell (`curl ... \| sh`) |
| APL006 | high | Remote servers over `http://` or `ws://` (loopback excluded) |
| APL007 | high | Filesystem access to `/`, `~`, home directories, whole drives or credential directories, including container mounts |
| APL008 | high | Shell, terminal or code-execution servers and tools |
| APL009 | high | Containers with `--privileged`, host namespaces, broad capabilities or the Docker socket |
| APL010 | medium | Destructive, financial or outbound-communication tools that need human-approval gating |
| APL011 | high | Human approval disabled for high-impact tools (`autoApprove`, `alwaysAllow`, `trust`) |
| APL012 | high | Tool-description poisoning: instructions aimed at the model in names, descriptions and parameter descriptions |
| APL013 | high | Hidden, zero-width, bidirectional and tag Unicode characters |
| APL014 | low | Tool descriptions longer than 1024 characters |
| APL015 | medium | Tool-name collisions and shadowing across servers, homoglyph names, duplicate JSON keys |
| APL016 | medium | Whole-environment pass-through (`envFile`, `--env-file`, `sudo -E`) and broad credentials or scopes |

[docs/rules.md](docs/rules.md) describes what each rule matches, why it matters, how to fix it, and its mapping to the
[OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/) (with the 2025
equivalents), the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
and Articles 14 (human oversight) and 15 (accuracy, robustness and cybersecurity) of the
[EU AI Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj). The mappings help triage; they are not a compliance
assessment.

## CI usage

### GitHub Action

The repository is a composite action. It runs the linter, uploads SARIF to GitHub code scanning, and then fails the
job if a finding at or above `fail-on` exists.

```yaml
name: agent-config-lint
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required to upload SARIF

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: NoxwardenHQ/agent-permission-lint@v0.1.0   # pin to a release tag or, preferably, a commit SHA
        with:
          paths: .
          fail-on: high
```

| Input | Default | Meaning |
|---|---|---|
| `paths` | `.` | space-separated files or directories |
| `fail-on` | `high` | `low`, `medium`, `high` or `none` |
| `ignore` | empty | comma-separated rule IDs to skip |
| `sarif-file` | `agent-permission-lint.sarif` | where the SARIF file is written |
| `upload-sarif` | `true` | upload to code scanning with `github/codeql-action/upload-sarif` |
| `category` | `agent-permission-lint` | code scanning category |

The action needs `python3` 3.10 or later on the runner; GitHub-hosted Ubuntu runners have it. Code scanning is
available for public repositories and, for private repositories, with GitHub Advanced Security. Set
`upload-sarif: "false"` if it is not available; the text report is still printed and the job still fails on findings.
Note that the action's default `fail-on` is `high`, while the command-line default is `low`.

### Other CI systems

```sh
python3 -m agent_permission_lint . --format sarif --output agent-permission-lint.sarif --fail-on none
python3 -m agent_permission_lint . --fail-on high
```

## Limitations

- Static analysis only. The linter sees what the configuration says, not what a server does. It cannot see the tools a
  server exposes at runtime unless you scan a tool manifest (for example a saved `tools/list` response), and it cannot
  detect a server that changes its tool definitions after it has been approved, behaves differently from its
  description, or is malicious in a pinned version.
- Pinning prevents silent updates of the server package; it does not cover that package's own dependencies.
- Detection of secrets, high-impact tools, shell servers and poisoned descriptions is heuristic. Expect some false
  positives (use `--ignore` or `--min-severity`) and do not treat a clean report as proof that a configuration is safe.
- Token scopes are not visible in configuration files. APL016 reports scope hints (service-role keys, `all` toolsets,
  privileged database users); it cannot tell what a token can actually do.
- Client behaviour differs. Approval prompts, environment inheritance and variable expansion are implemented by each
  client, and the linter does not model every client's defaults.
- Only JSON (with comments and trailing commas) is parsed. YAML and TOML client configurations are not read yet.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). New rules need a fixture that triggers them, a clean case that does not, and an
entry in the catalogue from which `docs/rules.md` is generated.

## Security

Please report vulnerabilities in this tool privately to security@noxwarden.com. See [SECURITY.md](SECURITY.md) and
https://noxwarden.com/security.html.

## License

Apache License 2.0. See [LICENSE](LICENSE).

---

Maintained by Noxwarden — https://noxwarden.com · Every intelligence needs a guardian.
