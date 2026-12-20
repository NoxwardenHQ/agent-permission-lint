# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0]

### Added

- Static linter for MCP server configurations (Claude Desktop, Claude Code `.mcp.json`, Cursor, VS Code, Cline,
  Gemini CLI and any JSON with `mcpServers`) and tool manifests (MCP `tools/list`, OpenAI Chat Completions and
  Responses function tools, Anthropic tool definitions).
- Rules APL001 to APL016 covering plaintext and high-entropy secrets, unpinned packages and images, remote scripts,
  unencrypted transport, broad filesystem grants, command execution, privileged containers, high-impact tools,
  approval bypass, tool-description poisoning, hidden Unicode, overlong descriptions, name shadowing and broad
  credentials.
- Mappings to the OWASP Top 10 for LLM Applications 2026 (with 2025 equivalents), the OWASP Top 10 for Agentic
  Applications 2026 and EU AI Act Articles 14 and 15.
- Text, JSON and SARIF 2.1.0 output; exit codes; `--fail-on`, `--ignore`, `--min-severity`.
- Position-tracking JSON parser that accepts comments and trailing commas and reports duplicate keys.
- Composite GitHub Action that uploads SARIF to code scanning.
