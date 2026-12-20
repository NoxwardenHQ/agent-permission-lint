"""Rule catalogue: identifiers, severities, rationale, fixes and references.

Framework identifiers are limited to entries that exist in the published
documents listed in ``FRAMEWORKS``. The OWASP Top 10 for LLM Applications 2026
is the primary mapping; the equivalent 2025 identifiers are kept as secondary
references because the 2026 edition renumbered several entries (for example
Excessive Agency moved from LLM06:2025 to LLM03:2026). The mapping is an aid to
triage, not a statement of compliance.
"""

from __future__ import annotations

from dataclasses import dataclass

DOCS_URL = "https://github.com/NoxwardenHQ/agent-permission-lint/blob/main/docs/rules.md"

FRAMEWORKS = {
    "LLM01:2026": ("OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection",
                   "https://genai.owasp.org/llm2026/llm012026-prompt-injection/"),
    "LLM02:2026": ("OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure",
                   "https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/"),
    "LLM03:2026": ("OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency",
                   "https://genai.owasp.org/llm2026/llm032026-excessive-agency/"),
    "LLM04:2026": ("OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain",
                   "https://genai.owasp.org/llm2026/llm042026-supply-chain/"),
    "LLM01:2025": ("OWASP Top 10 for LLM Applications 2025 - LLM01:2025 Prompt Injection",
                   "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"),
    "LLM02:2025": ("OWASP Top 10 for LLM Applications 2025 - LLM02:2025 Sensitive Information Disclosure",
                   "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/"),
    "LLM03:2025": ("OWASP Top 10 for LLM Applications 2025 - LLM03:2025 Supply Chain",
                   "https://genai.owasp.org/llmrisk/llm032025-supply-chain/"),
    "LLM06:2025": ("OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency",
                   "https://genai.owasp.org/llmrisk/llm062025-excessive-agency/"),
    "ASI01": ("OWASP Top 10 for Agentic Applications 2026 - ASI01 Agent Goal Hijack",
              "https://genai.owasp.org/top-10-for-agentic-applications-2026/"),
    "ASI02": ("OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation",
              "https://genai.owasp.org/top-10-for-agentic-applications-2026/"),
    "ASI03": ("OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse",
              "https://genai.owasp.org/top-10-for-agentic-applications-2026/"),
    "ASI04": ("OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities",
              "https://genai.owasp.org/top-10-for-agentic-applications-2026/"),
    "ASI05": ("OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE)",
              "https://genai.owasp.org/top-10-for-agentic-applications-2026/"),
    "EU-AI-Act-Art14": ("Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight",
                        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"),
    "EU-AI-Act-Art15": ("Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity",
                        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"),
}

MCP_LOCAL_SECURITY = ("MCP documentation - Local Server Security",
                      "https://modelcontextprotocol.io/docs/tutorials/security/local-server-security")
MCP_BEST_PRACTICES = ("MCP documentation - Security Best Practices",
                      "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices")
MCP_TOOLS_SPEC = ("MCP specification - Tools",
                  "https://modelcontextprotocol.io/specification/2025-06-18/server/tools")

SECURITY_SEVERITY = {"high": "8.0", "medium": "5.5", "low": "3.0"}
SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str  # PascalCase identifier for SARIF
    title: str
    severity: str
    rationale: str
    fix: str
    frameworks: tuple  # current editions (OWASP LLM 2026, OWASP Agentic 2026, EU AI Act)
    legacy_frameworks: tuple = ()  # OWASP Top 10 for LLM Applications 2025 equivalents
    references: tuple = ()

    @property
    def help_uri(self) -> str:
        return f"{DOCS_URL}#{self.id.lower()}"

    def all_references(self) -> list:
        refs = [FRAMEWORKS[f] for f in self.frameworks + self.legacy_frameworks]
        refs.extend(self.references)
        seen = set()
        unique = []
        for title, url in refs:
            if (title, url) not in seen:
                seen.add((title, url))
                unique.append((title, url))
        return unique


RULES = [
    Rule(
        id="APL001",
        name="PlaintextSecret",
        title="Plaintext secret in configuration",
        severity="high",
        rationale=(
            "A credential written into an agent configuration file is readable by anyone who can read "
            "the file, its backups and its version history, and by every process the agent starts. "
            "Configuration files are routinely committed, shared and pasted into support tickets."
        ),
        fix=(
            "Remove the literal value, rotate the credential, and reference it instead: "
            "${VAR} in Claude Code .mcp.json, ${env:VAR} in Cursor, ${input:id} or ${env:VAR} in "
            "VS Code, or a secret manager reference. Scope the replacement credential to what the "
            "server needs."
        ),
        frameworks=("LLM02:2026", "ASI03", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM02:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL002",
        name="PossibleSecret",
        title="High-entropy literal that may be a secret",
        severity="medium",
        rationale=(
            "The value does not match a known credential format but has the length and randomness of "
            "a key or token. If it is a credential, it has the same exposure as APL001."
        ),
        fix=(
            "If the value is a credential, handle it as in APL001. If it is not (for example a public "
            "identifier), ignore this finding with --ignore APL002 or move the value out of the "
            "secret-bearing fields."
        ),
        frameworks=("LLM02:2026", "ASI03", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM02:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL003",
        name="UnpinnedPackage",
        title="Server package or image is not pinned",
        severity="medium",
        rationale=(
            "Launchers such as npx -y, uvx, pipx run, pip install and docker run fetch whatever the "
            "registry serves at start time when no exact version is given. A compromised or "
            "hijacked release then runs with the agent's privileges on the next start, without any "
            "change to the configuration."
        ),
        fix=(
            "Pin an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3, pip install pkg==1.2.3), pin "
            "git sources to a full commit hash, and pin container images by digest "
            "(image@sha256:...). Review changes before moving the pin."
        ),
        frameworks=("LLM04:2026", "ASI04", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM03:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL004",
        name="ImageTagWithoutDigest",
        title="Container image pinned by tag only",
        severity="low",
        rationale=(
            "Image tags are mutable: the registry owner, or anyone who controls the repository, can "
            "point the same tag at different content. Only a digest identifies the exact image."
        ),
        fix="Reference the image by digest, for example ghcr.io/org/server:1.4.0@sha256:<digest>.",
        frameworks=("LLM04:2026", "ASI04", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM03:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL005",
        name="RemoteScriptExecution",
        title="Launch command downloads and executes remote code",
        severity="high",
        rationale=(
            "A launch command that pipes a download into a shell (curl ... | sh) executes whatever "
            "the remote host returns at that moment, with no version, signature or checksum."
        ),
        fix=(
            "Install the server once from a pinned, verified release and launch the installed "
            "binary. If a script is unavoidable, download a fixed version and verify its checksum "
            "before running it."
        ),
        frameworks=("LLM04:2026", "ASI04", "ASI05", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM03:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL006",
        name="UnencryptedTransport",
        title="Remote server reached over an unencrypted connection",
        severity="high",
        rationale=(
            "Plain http:// and ws:// connections expose authorization headers, tool arguments and "
            "tool results to anyone on the network path, and allow tool definitions and results to "
            "be altered in transit."
        ),
        fix="Use https:// or wss://. Loopback addresses (localhost, 127.0.0.0/8, ::1) are not flagged.",
        frameworks=("LLM02:2026", "ASI04", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM02:2025",),
        references=(MCP_BEST_PRACTICES,),
    ),
    Rule(
        id="APL007",
        name="BroadFilesystemScope",
        title="Server is granted the filesystem root, a home directory or a whole drive",
        severity="high",
        rationale=(
            "Granting /, ~, a home directory or a drive root gives the agent read and often write "
            "access to SSH keys, cloud credentials, browser profiles and other agents' "
            "configuration. A single injected instruction can then read or alter any of them."
        ),
        fix=(
            "Grant only the project or data directories the task needs. Prefer read-only access "
            "where the server supports it, and run the server in a container or sandbox with an "
            "explicit mount list."
        ),
        frameworks=("LLM03:2026", "ASI02", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM06:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL008",
        name="CommandExecutionCapability",
        title="Shell or arbitrary command execution is exposed to the agent",
        severity="high",
        rationale=(
            "A server or tool that runs shell commands or arbitrary code turns any successful "
            "prompt injection into code execution with the privileges of the user running the agent."
        ),
        fix=(
            "Remove the capability if the task does not need it. Otherwise run it in an isolated "
            "sandbox or container without credentials, restrict it to an allowlist of commands, and "
            "require human approval for every call."
        ),
        frameworks=("LLM03:2026", "ASI02", "ASI05", "EU-AI-Act-Art14", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM06:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL009",
        name="PrivilegedContainer",
        title="Container runs with host-level privileges",
        severity="high",
        rationale=(
            "--privileged, a mounted Docker socket, host namespaces or broad capabilities let code "
            "inside the container control the host, which removes the isolation the container was "
            "meant to provide."
        ),
        fix=(
            "Drop --privileged, host namespace flags and --cap-add=ALL/SYS_ADMIN, and do not mount "
            "/var/run/docker.sock. Grant individual capabilities only when documented as required."
        ),
        frameworks=("LLM03:2026", "ASI05", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM06:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL010",
        name="HighImpactAction",
        title="Tool performs destructive, financial or outbound actions",
        severity="medium",
        rationale=(
            "Deleting data, moving money and sending messages on someone's behalf are hard or "
            "impossible to undo. An agent acting on injected or mistaken instructions should not be "
            "able to take these actions without a person confirming them."
        ),
        fix=(
            "Keep these tools behind per-call human approval in the client, keep them out of any "
            "auto-approve list, and limit them server-side (amount limits, recipient allowlists, "
            "soft delete). Remove them if the agent does not need them."
        ),
        frameworks=("LLM03:2026", "ASI02", "EU-AI-Act-Art14"),
        legacy_frameworks=("LLM06:2025",),
        references=(MCP_TOOLS_SPEC,),
    ),
    Rule(
        id="APL011",
        name="ApprovalBypass",
        title="Human approval is disabled for high-impact tools",
        severity="high",
        rationale=(
            "Client settings such as autoApprove, alwaysAllow or trust run tools without asking the "
            "user. Applied to a whole server, to a wildcard or to destructive, financial, outbound or "
            "command-execution tools, they remove the last human check before an irreversible action."
        ),
        fix=(
            "Remove the wildcard or server-wide trust setting and list only read-only tools for "
            "automatic approval. Keep high-impact tools on per-call confirmation."
        ),
        frameworks=("LLM03:2026", "ASI02", "EU-AI-Act-Art14"),
        legacy_frameworks=("LLM06:2025",),
        references=(MCP_TOOLS_SPEC,),
    ),
    Rule(
        id="APL012",
        name="ToolDescriptionInjection",
        title="Tool metadata contains instructions aimed at the model",
        severity="high",
        rationale=(
            "Tool names, descriptions and parameter descriptions are sent to the model as trusted "
            "context. Text in them that tells the model to ignore instructions, hide actions from the "
            "user or read credential files is a known tool-poisoning technique."
        ),
        fix=(
            "Do not install the server until the text is explained. Report it to the maintainer, "
            "pin a reviewed version, and review tool definitions again on every update."
        ),
        frameworks=("LLM01:2026", "ASI01", "ASI04", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM01:2025",),
        references=(MCP_LOCAL_SECURITY, MCP_TOOLS_SPEC),
    ),
    Rule(
        id="APL013",
        name="HiddenUnicode",
        title="Hidden or bidirectional Unicode characters",
        severity="high",
        rationale=(
            "Zero-width characters, bidirectional controls and Unicode tag characters are invisible "
            "in most editors and review tools but are read by the model. They are used to hide "
            "instructions and to make two different names look identical."
        ),
        fix="Remove the characters. If they come from an upstream package, report it and pin a clean version.",
        frameworks=("LLM01:2026", "ASI01", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM01:2025",),
        references=(MCP_LOCAL_SECURITY,),
    ),
    Rule(
        id="APL014",
        name="OverlongDescription",
        title="Unusually long tool description",
        severity="low",
        rationale=(
            "Long descriptions are rarely needed to explain a tool and are a common place to hide "
            "instructions for the model. They also consume context on every request."
        ),
        fix="Read the full description, shorten it to what the model needs to choose the tool, and move documentation elsewhere.",
        frameworks=("LLM01:2026",),
        legacy_frameworks=("LLM01:2025",),
        references=(MCP_TOOLS_SPEC,),
    ),
    Rule(
        id="APL015",
        name="NameShadowing",
        title="Tool or server name collision or shadowing",
        severity="medium",
        rationale=(
            "When two servers expose the same tool name, or a description tells the model to use it "
            "instead of another tool, the model may call the wrong one. Duplicate keys in JSON are "
            "resolved silently by the last value, so a reviewer may read a definition that is not "
            "the one in effect."
        ),
        fix=(
            "Give tools unique, namespaced names, remove duplicate keys, and remove servers whose "
            "descriptions refer to other servers' tools."
        ),
        frameworks=("LLM01:2026", "ASI04", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM01:2025",),
        references=(MCP_TOOLS_SPEC,),
    ),
    Rule(
        id="APL016",
        name="BroadCredentials",
        title="Whole environment or broad credentials passed to a server",
        severity="medium",
        rationale=(
            "Env files, --env-file, sudo -E and administrator or service-role credentials give a "
            "server more authority than any single tool needs. If the server or the agent is "
            "misused, everything those credentials reach is exposed."
        ),
        fix=(
            "Pass only the named variables the server needs, use fine-grained or read-only tokens "
            "with the minimum scopes, and use a dedicated low-privilege database user."
        ),
        frameworks=("LLM03:2026", "LLM02:2026", "ASI03", "EU-AI-Act-Art15"),
        legacy_frameworks=("LLM06:2025", "LLM02:2025"),
        references=(MCP_LOCAL_SECURITY, MCP_BEST_PRACTICES),
    ),
]

RULES_BY_ID = {rule.id: rule for rule in RULES}

# What each rule matches, for docs/rules.md. Kept next to the catalogue so the
# documentation is regenerated from one source (scripts/gen_rules_doc.py).
DETECTS = {
    "APL001": (
        "String values anywhere in a server entry (env, headers, args, url, auth/oauth blocks) that match a known "
        "credential format (GitHub, GitLab, AWS access key ID, Anthropic, OpenAI, Google API key and OAuth client "
        "secret, Slack, Stripe, npm, Hugging Face, SendGrid, JWT, private key blocks); literal values of "
        "secret-named keys and headers (API_KEY, `*_TOKEN`, PASSWORD, Authorization, ...); values of secret-named "
        "command-line flags (--api-key, --token=...); NAME=VALUE arguments with a secret-named NAME; passwords "
        "and credential query parameters in URLs. References such as ${VAR}, ${env:VAR}, ${input:id}, $VAR, "
        "%VAR% and op:// are not reported, nor are obvious placeholders."
    ),
    "APL002": (
        "Literal values in env, headers and auth blocks, and values of --flag=value arguments, that are 20 to 512 "
        "characters of token-like text with high Shannon entropy and that matched no APL001 check. UUIDs, paths, "
        "host names and version strings are excluded."
    ),
    "APL003": (
        "npx, bunx, pnpx, npm exec, pnpm dlx, yarn dlx and bun x without an exact version or with a floating tag "
        "or range; uvx, uv tool run and pipx run without ==version (or uvx pkg@version); pip install, pip3 install, "
        "python -m pip install and uv pip install of unpinned requirements (unless --require-hashes is used); "
        "git sources without a 40-character commit hash; docker, podman, nerdctl and finch run with an image that "
        "has no tag or a floating tag such as latest. Commands inside sh -c / bash -c / cmd /c / env / sudo "
        "wrappers are included."
    ),
    "APL004": "Container images referenced by a fixed tag but without an @sha256 digest.",
    "APL005": (
        "curl, wget, Invoke-WebRequest or Invoke-RestMethod output piped into sh, bash, zsh, python, node, perl, "
        "ruby or iex, and `bash <(curl ...)` style process substitution, anywhere in the launch command."
    ),
    "APL006": (
        "http:// and ws:// URLs in any server field (url, args such as mcp-remote targets, env values), unless the "
        "host is loopback (localhost, *.localhost, 127.0.0.0/8, ::1, 0.0.0.0, host.docker.internal) or an "
        "unresolved reference."
    ),
    "APL007": (
        "Arguments, --flag=value values, roots/allowedDirectories entries and container mount sources that are "
        "the filesystem root, a home directory (~, $HOME, ${userHome}, %USERPROFILE%, `/Users/<name>`, "
        "`/home/<name>`, /root), all home directories, a drive root (`C:\\`, `/mnt/c`, `/Volumes/<name>`) or a credential "
        "directory (~/.ssh, ~/.aws, ~/.kube, ~/.gnupg, ~/.docker, ~/.config/gcloud and similar). Arguments passed "
        "to a container after the image name are container paths and are not checked."
    ),
    "APL008": (
        "Servers whose name, package or image name, or remote host contains shell, terminal, bash, powershell, "
        "exec, commander, cmd, ssh, commands, code-runner, code-interpreter and similar; tools whose name "
        "contains exec/shell/terminal/eval/spawn or starts with run/execute/start plus command/code/script/shell; "
        "tools whose description says they execute shell commands or arbitrary code."
    ),
    "APL009": (
        "Container runs with --privileged, --network/--pid/--ipc/--uts/--userns/--cgroupns host, --cap-add ALL, "
        "SYS_ADMIN, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, NET_ADMIN or SYS_RAWIO, seccomp/apparmor unconfined "
        "or label=disable, or a mounted docker.sock."
    ),
    "APL010": (
        "Tools whose name contains a destructive verb (delete, drop, truncate, destroy, wipe, purge, kill, revoke, "
        "...), a financial term (pay, transfer, refund, charge, withdraw, purchase, trade, ...), or starts with an "
        "outbound verb (send, post, publish, reply, forward, invite, share, notify, ...); tools that run arbitrary "
        "SQL; descriptions stating such actions; MCP annotations with destructiveHint true. Without a manifest, "
        "servers whose name, package or host indicates a payment, banking, trading, e-mail or messaging service."
    ),
    "APL011": (
        "Gemini CLI \"trust\": true; Cline \"autoApprove\" and Roo Code style \"alwaysAllow\" lists that contain a "
        "wildcard or a tool classified as destructive, financial, outbound or command execution (by name, or by "
        "its definition when a manifest for it is scanned in the same run)."
    ),
    "APL012": (
        "Tool descriptions, titles, parameter descriptions, defaults and examples that contain: requests to ignore "
        "earlier instructions; instructions to hide actions from the user or act without telling them; "
        "\"before using this tool, read/send ...\" preconditions; references to credential or agent configuration "
        "files (~/.ssh, id_rsa, .aws/credentials, .env, mcp.json, ...); pseudo-system markup such as `<IMPORTANT>` "
        "or `<system>`; role reassignment (\"you are now\"); requests to send conversation history, credentials or "
        "file contents."
    ),
    "APL013": (
        "Any key or string value in a scanned file containing zero-width characters (U+200B-U+200F, U+2060-U+2064, "
        "U+FEFF), bidirectional controls (U+202A-U+202E, U+2066-U+2069, U+061C), soft hyphen, U+180E, Unicode tag "
        "characters (U+E0000-U+E007F, decoded in the message) or supplementary variation selectors."
    ),
    "APL014": "Tool descriptions longer than 1024 characters.",
    "APL015": (
        "The same tool name, or names that differ only in case, '-', '_' or '.', defined by more than one server or "
        "manifest, or twice in one; tool names with non-ASCII or whitespace characters; descriptions that direct "
        "the model about another server's tool (\"instead of send_email ...\"); duplicate JSON keys (including a "
        "server defined twice in one file); a server name defined in several scanned files with different launch "
        "targets."
    ),
    "APL016": (
        "envFile entries; docker --env-file; sudo -E / --preserve-env; env variable names that combine a credential "
        "word with ADMIN, ROOT, SUPERUSER, SERVICE_ROLE, MASTER, OWNER or GLOBAL; `*_TOOLSETS` or `*_SCOPES` values and "
        "--scopes/--permissions/--toolsets/--tools flags set to all, *, admin, repo, write:org and similar; "
        "database URLs that log in as postgres, root, sa or admin."
    ),
}
