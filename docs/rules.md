# Rules

This file is generated from `agent_permission_lint/rules.py` by `scripts/gen_rules_doc.py`. Edit the catalogue, then regenerate.

Severities: **high** findings are directly exploitable or expose credentials; **medium** findings widen what an agent can do or depend on; **low** findings are hardening. In SARIF output they map to the levels error, warning and note and to the GitHub security-severity scores 8.0, 5.5 and 3.0.

Framework mappings are an aid to triage. They do not state that a configuration is or is not compliant with any framework or law. The primary OWASP mapping is the Top 10 for LLM Applications 2026; the equivalent 2025 identifiers are listed because the 2026 edition renumbered several entries. EU AI Act Articles 14 and 15 apply to high-risk AI systems as defined in the Act; they are listed where a finding concerns human oversight or cybersecurity of the system.

| ID | Severity | Title | Frameworks |
|----|----------|-------|------------|
| [APL001](#apl001) | high | Plaintext secret in configuration | LLM02:2026, ASI03, EU-AI-Act-Art15 |
| [APL002](#apl002) | medium | High-entropy literal that may be a secret | LLM02:2026, ASI03, EU-AI-Act-Art15 |
| [APL003](#apl003) | medium | Server package or image is not pinned | LLM04:2026, ASI04, EU-AI-Act-Art15 |
| [APL004](#apl004) | low | Container image pinned by tag only | LLM04:2026, ASI04, EU-AI-Act-Art15 |
| [APL005](#apl005) | high | Launch command downloads and executes remote code | LLM04:2026, ASI04, ASI05, EU-AI-Act-Art15 |
| [APL006](#apl006) | high | Remote server reached over an unencrypted connection | LLM02:2026, ASI04, EU-AI-Act-Art15 |
| [APL007](#apl007) | high | Server is granted the filesystem root, a home directory or a whole drive | LLM03:2026, ASI02, EU-AI-Act-Art15 |
| [APL008](#apl008) | high | Shell or arbitrary command execution is exposed to the agent | LLM03:2026, ASI02, ASI05, EU-AI-Act-Art14, EU-AI-Act-Art15 |
| [APL009](#apl009) | high | Container runs with host-level privileges | LLM03:2026, ASI05, EU-AI-Act-Art15 |
| [APL010](#apl010) | medium | Tool performs destructive, financial or outbound actions | LLM03:2026, ASI02, EU-AI-Act-Art14 |
| [APL011](#apl011) | high | Human approval is disabled for high-impact tools | LLM03:2026, ASI02, EU-AI-Act-Art14 |
| [APL012](#apl012) | high | Tool metadata contains instructions aimed at the model | LLM01:2026, ASI01, ASI04, EU-AI-Act-Art15 |
| [APL013](#apl013) | high | Hidden or bidirectional Unicode characters | LLM01:2026, ASI01, EU-AI-Act-Art15 |
| [APL014](#apl014) | low | Unusually long tool description | LLM01:2026 |
| [APL015](#apl015) | medium | Tool or server name collision or shadowing | LLM01:2026, ASI04, EU-AI-Act-Art15 |
| [APL016](#apl016) | medium | Whole environment or broad credentials passed to a server | LLM03:2026, LLM02:2026, ASI03, EU-AI-Act-Art15 |

## APL001

**Plaintext secret in configuration** - severity: high - SARIF name: `PlaintextSecret`

**What it checks.** String values anywhere in a server entry (env, headers, args, url, auth/oauth blocks) that match a known credential format (GitHub, GitLab, AWS access key ID, Anthropic, OpenAI, Google API key and OAuth client secret, Slack, Stripe, npm, Hugging Face, SendGrid, JWT, private key blocks); literal values of secret-named keys and headers (API_KEY, `*_TOKEN`, PASSWORD, Authorization, ...); values of secret-named command-line flags (--api-key, --token=...); NAME=VALUE arguments with a secret-named NAME; passwords and credential query parameters in URLs. References such as ${VAR}, ${env:VAR}, ${input:id}, $VAR, %VAR% and op:// are not reported, nor are obvious placeholders.

**Why it matters.** A credential written into an agent configuration file is readable by anyone who can read the file, its backups and its version history, and by every process the agent starts. Configuration files are routinely committed, shared and pasted into support tickets.

**Fix.** Remove the literal value, rotate the credential, and reference it instead: ${VAR} in Claude Code .mcp.json, ${env:VAR} in Cursor, ${input:id} or ${env:VAR} in VS Code, or a secret manager reference. Scope the replacement credential to what the server needs.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure; OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM02:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL002

**High-entropy literal that may be a secret** - severity: medium - SARIF name: `PossibleSecret`

**What it checks.** Literal values in env, headers and auth blocks, and values of --flag=value arguments, that are 20 to 512 characters of token-like text with high Shannon entropy and that matched no APL001 check. UUIDs, paths, host names and version strings are excluded.

**Why it matters.** The value does not match a known credential format but has the length and randomness of a key or token. If it is a credential, it has the same exposure as APL001.

**Fix.** If the value is a credential, handle it as in APL001. If it is not (for example a public identifier), ignore this finding with --ignore APL002 or move the value out of the secret-bearing fields.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure; OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM02:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL003

**Server package or image is not pinned** - severity: medium - SARIF name: `UnpinnedPackage`

**What it checks.** npx, bunx, pnpx, npm exec, pnpm dlx, yarn dlx and bun x without an exact version or with a floating tag or range; uvx, uv tool run and pipx run without ==version (or uvx pkg@version); pip install, pip3 install, python -m pip install and uv pip install of unpinned requirements (unless --require-hashes is used); git sources without a 40-character commit hash; docker, podman, nerdctl and finch run with an image that has no tag or a floating tag such as latest. Commands inside sh -c / bash -c / cmd /c / env / sudo wrappers are included.

**Why it matters.** Launchers such as npx -y, uvx, pipx run, pip install and docker run fetch whatever the registry serves at start time when no exact version is given. A compromised or hijacked release then runs with the agent's privileges on the next start, without any change to the configuration.

**Fix.** Pin an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3, pip install pkg==1.2.3), pin git sources to a full commit hash, and pin container images by digest (image@sha256:...). Review changes before moving the pin.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain; OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM03:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL004

**Container image pinned by tag only** - severity: low - SARIF name: `ImageTagWithoutDigest`

**What it checks.** Container images referenced by a fixed tag but without an @sha256 digest.

**Why it matters.** Image tags are mutable: the registry owner, or anyone who controls the repository, can point the same tag at different content. Only a digest identifies the exact image.

**Fix.** Reference the image by digest, for example ghcr.io/org/server:1.4.0@sha256:<digest>.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain; OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM03:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL005

**Launch command downloads and executes remote code** - severity: high - SARIF name: `RemoteScriptExecution`

**What it checks.** curl, wget, Invoke-WebRequest or Invoke-RestMethod output piped into sh, bash, zsh, python, node, perl, ruby or iex, and `bash <(curl ...)` style process substitution, anywhere in the launch command.

**Why it matters.** A launch command that pipes a download into a shell (curl ... | sh) executes whatever the remote host returns at that moment, with no version, signature or checksum.

**Fix.** Install the server once from a pinned, verified release and launch the installed binary. If a script is unavoidable, download a fixed version and verify its checksum before running it.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain; OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities; OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE); Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM03:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE)](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL006

**Remote server reached over an unencrypted connection** - severity: high - SARIF name: `UnencryptedTransport`

**What it checks.** http:// and ws:// URLs in any server field (url, args such as mcp-remote targets, env values), unless the host is loopback (localhost, *.localhost, 127.0.0.0/8, ::1, 0.0.0.0, host.docker.internal) or an unresolved reference.

**Why it matters.** Plain http:// and ws:// connections expose authorization headers, tool arguments and tool results to anyone on the network path, and allow tool definitions and results to be altered in transit.

**Fix.** Use https:// or wss://. Loopback addresses (localhost, 127.0.0.0/8, ::1) are not flagged.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure; OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM02:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)
- [MCP documentation - Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices)

## APL007

**Server is granted the filesystem root, a home directory or a whole drive** - severity: high - SARIF name: `BroadFilesystemScope`

**What it checks.** Arguments, --flag=value values, roots/allowedDirectories entries and container mount sources that are the filesystem root, a home directory (~, $HOME, ${userHome}, %USERPROFILE%, `/Users/<name>`, `/home/<name>`, /root), all home directories, a drive root (`C:\`, `/mnt/c`, `/Volumes/<name>`) or a credential directory (~/.ssh, ~/.aws, ~/.kube, ~/.gnupg, ~/.docker, ~/.config/gcloud and similar). Arguments passed to a container after the image name are container paths and are not checked.

**Why it matters.** Granting /, ~, a home directory or a drive root gives the agent read and often write access to SSH keys, cloud credentials, browser profiles and other agents' configuration. A single injected instruction can then read or alter any of them.

**Fix.** Grant only the project or data directories the task needs. Prefer read-only access where the server supports it, and run the server in a container or sandbox with an explicit mount list.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency; OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM06:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL008

**Shell or arbitrary command execution is exposed to the agent** - severity: high - SARIF name: `CommandExecutionCapability`

**What it checks.** Servers whose name, package or image name, or remote host contains shell, terminal, bash, powershell, exec, commander, cmd, ssh, commands, code-runner, code-interpreter and similar; tools whose name contains exec/shell/terminal/eval/spawn or starts with run/execute/start plus command/code/script/shell; tools whose description says they execute shell commands or arbitrary code.

**Why it matters.** A server or tool that runs shell commands or arbitrary code turns any successful prompt injection into code execution with the privileges of the user running the agent.

**Fix.** Remove the capability if the task does not need it. Otherwise run it in an isolated sandbox or container without credentials, restrict it to an allowlist of commands, and require human approval for every call.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency; OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation; OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE); Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM06:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE)](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL009

**Container runs with host-level privileges** - severity: high - SARIF name: `PrivilegedContainer`

**What it checks.** Container runs with --privileged, --network/--pid/--ipc/--uts/--userns/--cgroupns host, --cap-add ALL, SYS_ADMIN, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, NET_ADMIN or SYS_RAWIO, seccomp/apparmor unconfined or label=disable, or a mounted docker.sock.

**Why it matters.** --privileged, a mounted Docker socket, host namespaces or broad capabilities let code inside the container control the host, which removes the isolation the container was meant to provide.

**Fix.** Drop --privileged, host namespace flags and --cap-add=ALL/SYS_ADMIN, and do not mount /var/run/docker.sock. Grant individual capabilities only when documented as required.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency; OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE); Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM06:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE)](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL010

**Tool performs destructive, financial or outbound actions** - severity: medium - SARIF name: `HighImpactAction`

**What it checks.** Tools whose name contains a destructive verb (delete, drop, truncate, destroy, wipe, purge, kill, revoke, ...), a financial term (pay, transfer, refund, charge, withdraw, purchase, trade, ...), or starts with an outbound verb (send, post, publish, reply, forward, invite, share, notify, ...); tools that run arbitrary SQL; descriptions stating such actions; MCP annotations with destructiveHint true. Without a manifest, servers whose name, package or host indicates a payment, banking, trading, e-mail or messaging service.

**Why it matters.** Deleting data, moving money and sending messages on someone's behalf are hard or impossible to undo. An agent acting on injected or mistaken instructions should not be able to take these actions without a person confirming them.

**Fix.** Keep these tools behind per-call human approval in the client, keep them out of any auto-approve list, and limit them server-side (amount limits, recipient allowlists, soft delete). Remove them if the agent does not need them.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency; OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation; Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight. OWASP LLM Top 10 2025 equivalent: LLM06:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MCP specification - Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

## APL011

**Human approval is disabled for high-impact tools** - severity: high - SARIF name: `ApprovalBypass`

**What it checks.** Gemini CLI "trust": true; Cline "autoApprove" and Roo Code style "alwaysAllow" lists that contain a wildcard or a tool classified as destructive, financial, outbound or command execution (by name, or by its definition when a manifest for it is scanned in the same run).

**Why it matters.** Client settings such as autoApprove, alwaysAllow or trust run tools without asking the user. Applied to a whole server, to a wildcard or to destructive, financial, outbound or command-execution tools, they remove the last human check before an irreversible action.

**Fix.** Remove the wildcard or server-wide trust setting and list only read-only tools for automatic approval. Keep high-impact tools on per-call confirmation.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency; OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation; Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight. OWASP LLM Top 10 2025 equivalent: LLM06:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [MCP specification - Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

## APL012

**Tool metadata contains instructions aimed at the model** - severity: high - SARIF name: `ToolDescriptionInjection`

**What it checks.** Tool descriptions, titles, parameter descriptions, defaults and examples that contain: requests to ignore earlier instructions; instructions to hide actions from the user or act without telling them; "before using this tool, read/send ..." preconditions; references to credential or agent configuration files (~/.ssh, id_rsa, .aws/credentials, .env, mcp.json, ...); pseudo-system markup such as `<IMPORTANT>` or `<system>`; role reassignment ("you are now"); requests to send conversation history, credentials or file contents.

**Why it matters.** Tool names, descriptions and parameter descriptions are sent to the model as trusted context. Text in them that tells the model to ignore instructions, hide actions from the user or read credential files is a known tool-poisoning technique.

**Fix.** Do not install the server until the text is explained. Report it to the maintainer, pin a reviewed version, and review tool definitions again on every update.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection; OWASP Top 10 for Agentic Applications 2026 - ASI01 Agent Goal Hijack; OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM01:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI01 Agent Goal Hijack](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)
- [MCP specification - Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

## APL013

**Hidden or bidirectional Unicode characters** - severity: high - SARIF name: `HiddenUnicode`

**What it checks.** Any key or string value in a scanned file containing zero-width characters (U+200B-U+200F, U+2060-U+2064, U+FEFF), bidirectional controls (U+202A-U+202E, U+2066-U+2069, U+061C), soft hyphen, U+180E, Unicode tag characters (U+E0000-U+E007F, decoded in the message) or supplementary variation selectors.

**Why it matters.** Zero-width characters, bidirectional controls and Unicode tag characters are invisible in most editors and review tools but are read by the model. They are used to hide instructions and to make two different names look identical.

**Fix.** Remove the characters. If they come from an upstream package, report it and pin a clean version.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection; OWASP Top 10 for Agentic Applications 2026 - ASI01 Agent Goal Hijack; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM01:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI01 Agent Goal Hijack](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)

## APL014

**Unusually long tool description** - severity: low - SARIF name: `OverlongDescription`

**What it checks.** Tool descriptions longer than 1024 characters.

**Why it matters.** Long descriptions are rarely needed to explain a tool and are a common place to hide instructions for the model. They also consume context on every request.

**Fix.** Read the full description, shorten it to what the model needs to choose the tool, and move documentation elsewhere.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection. OWASP LLM Top 10 2025 equivalent: LLM01:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- [OWASP Top 10 for LLM Applications 2025 - LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [MCP specification - Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

## APL015

**Tool or server name collision or shadowing** - severity: medium - SARIF name: `NameShadowing`

**What it checks.** The same tool name, or names that differ only in case, '-', '_' or '.', defined by more than one server or manifest, or twice in one; tool names with non-ASCII or whitespace characters; descriptions that direct the model about another server's tool ("instead of send_email ..."); duplicate JSON keys (including a server defined twice in one file); a server name defined in several scanned files with different launch targets.

**Why it matters.** When two servers expose the same tool name, or a description tells the model to use it instead of another tool, the model may call the wrong one. Duplicate keys in JSON are resolved silently by the last value, so a reviewer may read a definition that is not the one in effect.

**Fix.** Give tools unique, namespaced names, remove duplicate keys, and remove servers whose descriptions refer to other servers' tools.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection; OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM01:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- [MCP specification - Tools](https://modelcontextprotocol.io/specification/2025-06-18/server/tools)

## APL016

**Whole environment or broad credentials passed to a server** - severity: medium - SARIF name: `BroadCredentials`

**What it checks.** envFile entries; docker --env-file; sudo -E / --preserve-env; env variable names that combine a credential word with ADMIN, ROOT, SUPERUSER, SERVICE_ROLE, MASTER, OWNER or GLOBAL; `*_TOOLSETS` or `*_SCOPES` values and --scopes/--permissions/--toolsets/--tools flags set to all, *, admin, repo, write:org and similar; database URLs that log in as postgres, root, sa or admin.

**Why it matters.** Env files, --env-file, sudo -E and administrator or service-role credentials give a server more authority than any single tool needs. If the server or the agent is misused, everything those credentials reach is exposed.

**Fix.** Pass only the named variables the server needs, use fine-grained or read-only tokens with the minimum scopes, and use a dedicated low-privilege database user.

**Mappings.** OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency; OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure; OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse; Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity. OWASP LLM Top 10 2025 equivalent: LLM06:2025, LLM02:2025.

**References.**

- [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- [OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
- [OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [OWASP Top 10 for LLM Applications 2025 - LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)
- [MCP documentation - Local Server Security](https://modelcontextprotocol.io/docs/tutorials/security/local-server-security)
- [MCP documentation - Security Best Practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices)

## Framework sources

- `LLM01:2026`: [OWASP Top 10 for LLM Applications 2026 - LLM01:2026 Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/)
- `LLM02:2026`: [OWASP Top 10 for LLM Applications 2026 - LLM02:2026 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/)
- `LLM03:2026`: [OWASP Top 10 for LLM Applications 2026 - LLM03:2026 Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/)
- `LLM04:2026`: [OWASP Top 10 for LLM Applications 2026 - LLM04:2026 Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/)
- `LLM01:2025`: [OWASP Top 10 for LLM Applications 2025 - LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)
- `LLM02:2025`: [OWASP Top 10 for LLM Applications 2025 - LLM02:2025 Sensitive Information Disclosure](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/)
- `LLM03:2025`: [OWASP Top 10 for LLM Applications 2025 - LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
- `LLM06:2025`: [OWASP Top 10 for LLM Applications 2025 - LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- `ASI01`: [OWASP Top 10 for Agentic Applications 2026 - ASI01 Agent Goal Hijack](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- `ASI02`: [OWASP Top 10 for Agentic Applications 2026 - ASI02 Tool Misuse and Exploitation](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- `ASI03`: [OWASP Top 10 for Agentic Applications 2026 - ASI03 Identity and Privilege Abuse](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- `ASI04`: [OWASP Top 10 for Agentic Applications 2026 - ASI04 Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- `ASI05`: [OWASP Top 10 for Agentic Applications 2026 - ASI05 Unexpected Code Execution (RCE)](https://genai.owasp.org/top-10-for-agentic-applications-2026/)
- `EU-AI-Act-Art14`: [Regulation (EU) 2024/1689 (AI Act), Article 14 - Human oversight](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
- `EU-AI-Act-Art15`: [Regulation (EU) 2024/1689 (AI Act), Article 15 - Accuracy, robustness and cybersecurity](https://eur-lex.europa.eu/eli/reg/2024/1689/oj)
