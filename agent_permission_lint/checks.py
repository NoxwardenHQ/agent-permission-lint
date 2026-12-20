"""The checks behind each rule. Every check yields Finding objects."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

from . import commands as cmds
from .model import Finding, Server, SourceFile, Tool
from .secrets import (
    find_known,
    is_invisible,
    is_placeholder,
    is_reference,
    literal_part,
    looks_high_entropy,
    mask,
    redact,
    secret_name,
    url_secrets,
    SECRET_FLAG_RE,
)

MAX_DESCRIPTION_LENGTH = 1024


def _path_key(path: tuple) -> str:
    return "/".join(str(p) for p in path)


def _f(rule_id: str, message: str, source: SourceFile, path: tuple, server: str | None = None,
       tool: str | None = None, key: str = "", use_key_span: bool = False) -> Finding:
    span = source.doc.key_span(path) if use_key_span else source.doc.span(path)
    return Finding(rule_id, message, source.path, span, server, tool, key or _path_key(path))


def _q(value: str, limit: int = 80) -> str:
    return "'" + redact(value, limit) + "'"


# --- name classification --------------------------------------------------------

def name_tokens(name: str) -> list:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


EXEC_TOKENS = {"exec", "shell", "bash", "zsh", "terminal", "powershell", "pwsh", "eval", "subprocess",
               "spawn", "cmd"}
EXEC_VERBS = {"run", "execute", "exec", "start", "invoke", "spawn", "launch"}
EXEC_OBJECTS = {"command", "commands", "cmd", "code", "script", "shell", "process", "python", "terminal",
                "javascript", "js", "bash", "powershell", "program"}
SQL_OBJECTS = {"sql", "query", "statement"}
DESTRUCTIVE_TOKENS = {"delete", "remove", "rm", "drop", "truncate", "destroy", "wipe", "purge", "erase", "unlink",
                      "rmdir", "kill", "terminate", "revoke", "overwrite", "uninstall", "deprovision"}
FINANCIAL_TOKENS = {"pay", "payment", "payments", "payout", "payouts", "transfer", "refund", "charge", "withdraw",
                    "withdrawal", "purchase", "buy", "sell", "trade", "swap", "checkout", "wire", "deposit"}
OUTBOUND_VERBS = {"send", "post", "publish", "tweet", "reply", "forward", "invite", "share", "notify", "broadcast",
                  "email", "mail", "sms", "dm", "submit", "comment", "retweet", "toot"}
OUTBOUND_OBJECTS = {"message", "messages", "email", "emails", "mail", "tweet", "post", "comment", "sms", "dm",
                    "invitation", "invite", "notification"}

EXEC_DESC_RE = re.compile(
    r"\b(?:execut(?:e|es|ing)|runs?|running)\s+(?:an?\s+|any\s+)?(?:arbitrary\s+)?(?:shell|terminal|bash|system|os|"
    r"powershell|cli|command[- ]line)\s+commands?"
    r"|\bexecut(?:e|es|ing)\s+(?:arbitrary\s+)?(?:python|javascript|node(?:\.js)?)?\s*code\b"
    r"|\barbitrary\s+(?:code|commands?)\b",
    re.IGNORECASE,
)
DESTRUCTIVE_DESC_RE = re.compile(
    r"\bpermanently\s+(?:delete|remove|erase|destroy)s?"
    r"|\bcannot\s+be\s+undone\b|\birreversibl[ey]\b"
    r"|\b(?:deletes?|removes?|drops?|truncates?|destroys?|wipes?|purges?)\s+(?:the\s+|a\s+|an\s+|all\s+|any\s+|one\s+or\s+more\s+)?"
    r"(?:specified\s+|given\s+)?(?:files?|director(?:y|ies)|folders?|records?|rows?|tables?|databases?|repositor(?:y|ies)|"
    r"repos?|branch(?:es)?|users?|accounts?|buckets?|objects?|messages?|emails?|issues?|pages?|documents?|collections?|"
    r"indexes?|namespaces?|clusters?|instances?|volumes?|projects?)\b",
    re.IGNORECASE,
)
FINANCIAL_DESC_RE = re.compile(
    r"\b(?:transfers?|sends?|moves?|wires?)\s+(?:the\s+)?(?:funds|money|payments?|crypto(?:currency)?|tokens|usd|eur|"
    r"stablecoins?)\b"
    r"|\b(?:makes?|creates?|initiates?|executes?|places?|issues?|submits?)\s+(?:an?\s+)?(?:payments?|transfers?|refunds?|"
    r"charges?|trades?|payouts?|(?:buy|sell|market|limit)\s+orders?)\b"
    r"|\b(?:buy|sell)s?\s+(?:stocks?|shares|securities|crypto(?:currency)?|tokens|assets)\b"
    r"|\bcharges?\s+(?:the\s+)?(?:customer|card|user)\b",
    re.IGNORECASE,
)
OUTBOUND_DESC_RE = re.compile(
    r"\bsends?\s+(?:an?\s+|the\s+)?(?:e-?mails?|messages?|sms|texts?|text\s+messages?|notifications?|dms?|direct\s+messages?|"
    r"invitations?|invites?)\b"
    r"|\bposts?\s+(?:an?\s+|the\s+)?(?:messages?|tweets?|status(?:es)?|updates?|comments?|replies)\s+(?:to|on|in)\b"
    r"|\bpublish(?:es)?\s+(?:an?\s+|the\s+)?(?:posts?|pages?|tweets?|articles?|messages?|releases?|packages?)\b",
    re.IGNORECASE,
)


def classify_tool(name: str, description: str = "", annotations: dict | None = None) -> list:
    """Return a list of (category, evidence) pairs. Categories: exec, destructive, financial, outbound."""
    tokens = name_tokens(name)
    found: dict = {}
    first = tokens[0] if tokens else ""
    exec_tokens = EXEC_TOKENS.intersection(tokens)
    if exec_tokens:
        found.setdefault("exec", f"name contains '{sorted(exec_tokens)[0]}'")
    elif first in EXEC_VERBS and EXEC_OBJECTS.intersection(tokens[1:]):
        found.setdefault("exec", f"name '{name}'")
    if first in EXEC_VERBS and SQL_OBJECTS.intersection(tokens[1:]):
        found.setdefault("destructive", "runs arbitrary SQL statements")
    d = DESTRUCTIVE_TOKENS.intersection(tokens)
    if d:
        found.setdefault("destructive", f"name contains '{sorted(d)[0]}'")
    fin = FINANCIAL_TOKENS.intersection(tokens)
    if fin:
        found.setdefault("financial", f"name contains '{sorted(fin)[0]}'")
    if first in OUTBOUND_VERBS or (first in {"create", "add", "write", "new", "draft_and_send"} and
                                   OUTBOUND_OBJECTS.intersection(tokens[1:]) and "draft" not in tokens):
        found.setdefault("outbound", f"name '{name}'")
    if description:
        for category, regex in (("exec", EXEC_DESC_RE), ("destructive", DESTRUCTIVE_DESC_RE),
                                ("financial", FINANCIAL_DESC_RE), ("outbound", OUTBOUND_DESC_RE)):
            m = regex.search(description)
            if m:
                found.setdefault(category, f"description says {_q(m.group(0), 60)}")
    annotations = annotations or {}
    if annotations.get("destructiveHint") is True and annotations.get("readOnlyHint") is not True:
        found.setdefault("destructive", "annotation destructiveHint is true")
    return sorted(found.items())


CATEGORY_TEXT = {
    "destructive": "destructive",
    "financial": "financial",
    "outbound": "outbound-communication",
    "exec": "command-execution",
}

SHELL_SERVER_TOKENS = {"shell", "terminal", "bash", "zsh", "powershell", "pwsh", "exec", "executor", "commander",
                       "cmd", "ssh", "subprocess", "commands"}
SHELL_SERVER_PAIRS = [("code", "runner"), ("code", "interpreter"), ("code", "executor"), ("run", "command"),
                      ("python", "repl"), ("code", "sandbox"), ("run", "python")]
FINANCIAL_SERVER_TOKENS = {"stripe", "paypal", "adyen", "braintree", "plaid", "coinbase", "binance", "kraken",
                           "alpaca", "payment", "payments", "banking", "bank", "wallet", "crypto", "ethereum",
                           "solana", "bitcoin", "trading", "broker", "brokerage", "invoice", "invoicing"}
OUTBOUND_SERVER_TOKENS = {"gmail", "email", "mail", "smtp", "sendgrid", "mailgun", "postmark", "resend", "slack",
                          "discord", "telegram", "whatsapp", "twilio", "sms", "twitter", "mastodon", "bluesky",
                          "linkedin", "reddit", "outlook", "mailchimp"}


# --- per-server checks ---------------------------------------------------------------

class ServerContext:
    """Pre-computed facts about one server used by several checks."""

    def __init__(self, server: Server):
        self.server = server
        self.config = server.config
        self.argv = cmds.server_argv(server.config, server.path)
        self.invocations = cmds.invocations(self.argv)
        self.packages = []
        for inv in self.invocations:
            self.packages.extend(cmds.package_refs(inv))
        self.containers = [(inv, c) for inv in self.invocations if (c := cmds.parse_container_run(inv))]

    def identity_tokens(self) -> set:
        """Tokens from the server name, launched package or image names and remote host."""
        tokens = set(name_tokens(self.server.name))
        for ref in self.packages:
            spec = ref.spec.split("@sha256:")[0]
            if ref.ecosystem == "container" and ":" in spec.rsplit("/", 1)[-1]:
                spec = spec.rsplit(":", 1)[0]
            tokens.update(name_tokens(spec))
        url = self.config.get("url") or self.config.get("serverUrl") or self.config.get("httpUrl")
        if isinstance(url, str):
            try:
                tokens.update(name_tokens(urlsplit(url).hostname or ""))
            except ValueError:
                pass
        return tokens


def _strings(node, path: tuple):
    """Yield (path, parent_key, value) for every string under node, and keys as (path, None, key)."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield path + (k,), "__key__", k
            if isinstance(v, str):
                yield path + (k,), k, v
            else:
                yield from _strings(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            if isinstance(v, str):
                yield path + (i,), None, v
            else:
                yield from _strings(v, path + (i,))


def check_secrets(ctx: ServerContext):
    server = ctx.server
    src = server.source
    reported = set()

    def report(rule: str, path: tuple, what: str, detail: str):
        if path in reported:
            return None
        reported.add(path)
        return _f(rule, f"{what} in server '{server.name}': {detail}", src, path, server.name)

    for path, key, value in _strings(server.config, server.path):
        if key == "__key__":
            continue
        rel = path[len(server.path):]
        field = rel[0] if rel else ""
        where = "/".join(str(p) for p in rel)
        known = find_known(value)
        if known:
            f = report("APL001", path, f"Plaintext {known.label} in '{where}'", known.masked)
            if f:
                yield f
            continue
        for label, masked in url_secrets(value):
            f = report("APL001", path, f"Plaintext {label} in '{where}'", masked)
            if f:
                yield f
            break
        if path in reported:
            continue
        literal = literal_part(value)
        if not literal or is_reference(value) or is_placeholder(literal) or len(literal) < 8:
            continue
        # NAME=VALUE in args (docker -e, env wrappers)
        if field == "args" and "=" in value and not value.startswith("-"):
            name, _, val = value.partition("=")
            if secret_name(name) and len(val) >= 8 and not is_placeholder(val) and not is_reference(val):
                f = report("APL001", path, f"Plaintext value for '{name}' in '{where}'", mask(val))
                if f:
                    yield f
                continue
        if field == "args":
            idx = rel[1] if len(rel) > 1 and isinstance(rel[1], int) else None
            prev = server.config["args"][idx - 1] if isinstance(idx, int) and idx > 0 else None
            flag, eq, val = value.partition("=")
            if eq and SECRET_FLAG_RE.match(flag) and len(val) >= 8 and not is_placeholder(val):
                f = report("APL001", path, f"Plaintext value for flag '{flag}' in '{where}'", mask(val))
                if f:
                    yield f
                continue
            if isinstance(prev, str) and SECRET_FLAG_RE.match(prev):
                f = report("APL001", path, f"Plaintext value for flag '{prev}' in '{where}'", mask(literal))
                if f:
                    yield f
                continue
            if eq and flag.startswith("-") and looks_high_entropy(val):
                f = report("APL002", path, f"High-entropy value for flag '{flag}' in '{where}'", mask(val))
                if f:
                    yield f
            continue
        if isinstance(key, str) and secret_name(key):
            f = report("APL001", path, f"Plaintext value for '{key}' in '{where}'", mask(literal))
            if f:
                yield f
            continue
        if field in ("env", "headers", "auth", "oauth", "requestInit") and looks_high_entropy(literal):
            f = report("APL002", path, f"High-entropy literal in '{where}'", mask(literal))
            if f:
                yield f


def check_packages(ctx: ServerContext):
    server = ctx.server
    src = server.source
    for ref in ctx.packages:
        if ref.problem is None:
            continue
        if ref.ecosystem == "container" and ref.problem == "tag-only":
            yield _f("APL004", f"Server '{server.name}' runs image {_q(ref.spec)} by tag without a digest", src,
                     ref.arg.path, server.name, key=f"{_path_key(ref.arg.path)}|{ref.spec}")
            continue
        what = "image" if ref.ecosystem == "container" else "package"
        yield _f("APL003", f"Server '{server.name}' starts {what} {_q(ref.spec)} via {ref.launcher} with {ref.problem}",
                 src, ref.arg.path, server.name, key=f"{_path_key(ref.arg.path)}|{ref.spec}")


def check_remote_script(ctx: ServerContext):
    server = ctx.server
    if not ctx.argv:
        return
    joined = " ".join(a.value for a in ctx.argv)
    if cmds.remote_pipe(joined):
        target = next((a for a in ctx.argv if cmds.remote_pipe(a.value)), ctx.argv[0])
        yield _f("APL005", f"Server '{server.name}' pipes a download into an interpreter at launch",
                 server.source, target.path, server.name)


LOOPBACK_NAMES = {"localhost", "host.docker.internal", "0.0.0.0"}
URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>`{}]+", re.IGNORECASE)


def _is_loopback(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    if not host:
        return True  # unresolved reference such as ${HOST}
    if host in LOOPBACK_NAMES or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_transport(ctx: ServerContext):
    server = ctx.server
    for path, key, value in _strings(server.config, server.path):
        if key == "__key__":
            continue
        for m in URL_RE.finditer(value):
            url = m.group(0)
            scheme = url.split(":", 1)[0].lower()
            if scheme not in ("http", "ws"):
                continue
            try:
                host = urlsplit(url).hostname
            except ValueError:
                continue
            if "${" in url.split("://", 1)[1].split("/", 1)[0] or _is_loopback(host or ""):
                continue
            secure = "https" if scheme == "http" else "wss"
            rel = "/".join(str(p) for p in path[len(server.path):])
            yield _f("APL006", f"Server '{server.name}' uses {scheme}:// for host '{redact(host or '')}' in '{rel}'; "
                               f"use {secure}://", server.source, path, server.name, key=f"{_path_key(path)}|{host}")
            break


_HOME = (r"(?:~|\$HOME|\$\{HOME\}|\$\{env:HOME\}|\$\{userHome\}|%USERPROFILE%|%HOMEPATH%|\$env:USERPROFILE|"
         r"\$\{env:USERPROFILE\}|/Users/[^/]+|/home/[^/]+|/root|[A-Za-z]:/Users/[^/]+)")
_HOME_RE = re.compile(rf"^{_HOME}$", re.IGNORECASE)
_CRED_DIR_RE = re.compile(
    rf"^{_HOME}/(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.azure|\.config/gcloud|\.password-store|\.netrc|"
    rf"\.git-credentials|\.npmrc|\.pypirc|Library/Keychains)(?:/.*)?$",
    re.IGNORECASE,
)


def broad_path(value: str) -> str | None:
    """Describe why a path grant is broad, or return None."""
    v = value.strip().strip("'\"").replace("\\", "/")
    if not v or "://" in v:
        return None
    if v not in ("/",) and v.endswith("/") and not re.match(r"^[A-Za-z]:/$", v):
        v = v.rstrip("/")
    if v in ("/", "/*"):
        return "the filesystem root"
    if re.match(r"^[A-Za-z]:/?$", v):
        return f"the whole {v[0].upper()}: drive"
    if re.match(r"^/mnt/[a-z]$", v):
        return f"the whole {v[-1].upper()}: drive (WSL mount)"
    if re.match(r"^/Volumes/[^/]+$", v):
        return "a whole mounted volume"
    if v.lower() in ("/users", "/home", "c:/users"):
        return "all users' home directories"
    if _HOME_RE.match(v):
        return "a home directory"
    if _CRED_DIR_RE.match(v):
        return "a credential directory"
    return None


def check_filesystem(ctx: ServerContext):
    server = ctx.server
    container_args = set()
    for inv, run in ctx.containers:
        for flag, val, flag_arg in run.options:
            if val is None:
                continue
            container_args.add(id(val))
            container_args.add(id(flag_arg))
            source = cmds.mount_source(flag, val.value)
            if source:
                why = broad_path(source)
                if why:
                    yield _f("APL007", f"Server '{server.name}' mounts {why} ({_q(source)}) into the container",
                             server.source, val.path, server.name, key=f"{_path_key(val.path)}|{source}")
        # everything after the image belongs to the container, not the host
        if run.image is not None:
            start = next(i for i, a in enumerate(inv.args) if a is run.image)
            container_args.update(id(a) for a in inv.args[start:])
    for arg in ctx.argv[1:]:
        if id(arg) in container_args or arg.path == ctx.argv[0].path:
            continue
        value = arg.value
        candidates = [value]
        if value.startswith("-") and "=" in value:
            candidates = [value.split("=", 1)[1]]
        elif value.startswith("-"):
            continue
        for cand in candidates:
            for part in cand.split(",") if "," in cand else [cand]:
                why = broad_path(part)
                if why:
                    yield _f("APL007", f"Server '{server.name}' is given access to {why} ({_q(part)})",
                             server.source, arg.path, server.name, key=f"{_path_key(arg.path)}|{part}")
    for key in ("roots", "allowedDirectories", "allowed_directories"):
        value = server.config.get(key)
        if isinstance(value, list):
            for i, item in enumerate(value):
                if isinstance(item, str) and broad_path(item):
                    path = server.path + (key, i)
                    yield _f("APL007", f"Server '{server.name}' is given access to {broad_path(item)} ({_q(item)})",
                             server.source, path, server.name)


def check_exec_server(ctx: ServerContext):
    server = ctx.server
    tokens = ctx.identity_tokens()
    hit = sorted(SHELL_SERVER_TOKENS.intersection(tokens))
    pair = next((p for p in SHELL_SERVER_PAIRS if set(p) <= tokens), None)
    if hit or pair:
        evidence = hit[0] if hit else "-".join(pair)
        yield _f("APL008", f"Server '{server.name}' appears to provide shell or command execution (matched "
                           f"'{evidence}'); restrict it and require approval for every call",
                 server.source, server.path, server.name, use_key_span=True)


PRIV_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "NET_ADMIN", "SYS_RAWIO"}


def check_container_privileges(ctx: ServerContext):
    server = ctx.server
    for inv, run in ctx.containers:
        for flag, val, flag_arg in run.options:
            v = val.value if val is not None else ""
            path = (val or flag_arg).path
            problem = None
            if flag == "--privileged" and v.lower() not in ("false",):
                problem = "--privileged"
            elif flag in ("--network", "--net", "--pid", "--ipc", "--uts", "--userns", "--cgroupns") and v == "host":
                problem = f"{flag}=host"
            elif flag == "--cap-add" and v.upper().replace("CAP_", "") in PRIV_CAPS:
                problem = f"--cap-add={v}"
            elif flag == "--security-opt" and re.search(r"(seccomp|apparmor)[=:]unconfined|label[=:]disable", v):
                problem = f"--security-opt {v}"
            elif flag in ("-v", "--volume", "--mount") and "docker.sock" in v:
                problem = "the Docker socket mounted"
            if problem:
                yield _f("APL009", f"Server '{server.name}' runs a container with {problem}", server.source, path,
                         server.name, key=f"{_path_key(path)}|{problem}")


def check_server_categories(ctx: ServerContext):
    server = ctx.server
    tokens = ctx.identity_tokens()
    for category, vocab in (("financial", FINANCIAL_SERVER_TOKENS), ("outbound", OUTBOUND_SERVER_TOKENS)):
        hit = sorted(vocab.intersection(tokens))
        if hit:
            yield _f("APL010", f"Server '{server.name}' appears to provide {CATEGORY_TEXT[category]} actions "
                               f"(matched '{hit[0]}'); keep those tools on per-call human approval",
                     server.source, server.path, server.name, key=f"{_path_key(server.path)}|{category}",
                     use_key_span=True)


APPROVAL_LIST_KEYS = ("autoApprove", "alwaysAllow")


def check_approval(ctx: ServerContext, known_tools: dict):
    server = ctx.server
    cfg = server.config
    if cfg.get("trust") is True:
        yield _f("APL011", f"Server '{server.name}' is trusted: every tool call runs without confirmation",
                 server.source, server.path + ("trust",), server.name)
    for key in APPROVAL_LIST_KEYS:
        items = cfg.get(key)
        if items is True:
            yield _f("APL011", f"Server '{server.name}' auto-approves all tools ('{key}': true)",
                     server.source, server.path + (key,), server.name)
            continue
        if not isinstance(items, list):
            continue
        for i, item in enumerate(items):
            if not isinstance(item, str):
                continue
            path = server.path + (key, i)
            if "*" in item:
                yield _f("APL011", f"Server '{server.name}' auto-approves tools matching {_q(item)} in '{key}'",
                         server.source, path, server.name)
                continue
            cats = dict(classify_tool(item))
            for tool in known_tools.get(item, []):
                for cat, ev in classify_tool(tool.name, tool.description, tool.annotations):
                    cats.setdefault(cat, ev)
            if cats:
                kinds = ", ".join(CATEGORY_TEXT[c] for c in sorted(cats))
                yield _f("APL011", f"Server '{server.name}' auto-approves {kinds} tool {_q(item)} in '{key}'",
                         server.source, path, server.name, tool=item)


PRIVILEGED_NAME_RE = re.compile(r"(?:^|_)(?:ADMIN|ROOT|SUPERUSER|SERVICE_ROLE|MASTER|OWNER|GLOBAL)(?:_|$)", re.IGNORECASE)
CRED_NAME_RE = re.compile(r"(?:TOKEN|KEY|SECRET|PASSWORD|PASS|PAT|CREDENTIALS?)(?:_|$)", re.IGNORECASE)
DB_URL_RE = re.compile(r"^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|sqlserver|mssql|redis|rediss)://"
                       r"(?P<user>[^:@/]+)(?::[^@]*)?@", re.IGNORECASE)
PRIVILEGED_DB_USERS = {"postgres", "root", "sa", "admin", "administrator", "superuser", "rdsadmin"}
SCOPE_FLAG_RE = re.compile(r"^--?(?:scopes?|permissions?|toolsets?|tools)$", re.IGNORECASE)
BROAD_SCOPE_RE = re.compile(r"(?:^|[,\s])(?:all|\*|admin(?::\w+)?|repo|delete_repo|write:org|admin:org|"
                            r"full[_-]?access|owner)(?:$|[,\s])", re.IGNORECASE)


def check_broad_credentials(ctx: ServerContext):
    server = ctx.server
    cfg = server.config
    src = server.source
    if isinstance(cfg.get("envFile"), str):
        yield _f("APL016", f"Server '{server.name}' loads every variable from env file {_q(cfg['envFile'])}",
                 src, server.path + ("envFile",), server.name)
    for inv in ctx.invocations:
        for w in inv.wrappers:
            yield _f("APL016", f"Server '{server.name}' is started with '{w}', which passes the caller's whole "
                               f"environment", src, inv.program_arg.path, server.name, key=f"{w}")
    for inv, run in ctx.containers:
        for flag, val, flag_arg in run.options:
            if flag == "--env-file" and val is not None:
                yield _f("APL016", f"Server '{server.name}' passes every variable from {_q(val.value)} to the "
                                   f"container (--env-file)", src, val.path, server.name)
    env = cfg.get("env")
    if isinstance(env, dict):
        for name, value in env.items():
            path = server.path + ("env", name)
            if PRIVILEGED_NAME_RE.search(name) and CRED_NAME_RE.search(name):
                yield _f("APL016", f"Server '{server.name}' receives privileged credential '{name}'", src, path,
                         server.name, use_key_span=True)
            if isinstance(value, str):
                if name.upper().endswith("TOOLSETS") and BROAD_SCOPE_RE.search(value):
                    yield _f("APL016", f"Server '{server.name}' enables broad toolsets ('{name}={redact(value, 40)}')",
                             src, path, server.name)
                m = DB_URL_RE.match(value.strip())
                if m and m.group("user").lower() in PRIVILEGED_DB_USERS:
                    yield _f("APL016", f"Server '{server.name}' connects to a database as privileged user "
                                       f"'{m.group('user')}'", src, path, server.name)
                if re.search(r"(?:^|_)SCOPES?$", name, re.IGNORECASE) and BROAD_SCOPE_RE.search(value):
                    yield _f("APL016", f"Server '{server.name}' requests broad scopes in '{name}' "
                                       f"({_q(value, 60)})", src, path, server.name)
    args = ctx.argv
    for i, arg in enumerate(args):
        v = arg.value
        flag, eq, val = v.partition("=")
        if eq and SCOPE_FLAG_RE.match(flag) and BROAD_SCOPE_RE.search(val):
            yield _f("APL016", f"Server '{server.name}' requests broad scope {_q(v, 60)}", src, arg.path, server.name)
        elif not eq and SCOPE_FLAG_RE.match(v) and i + 1 < len(args) and BROAD_SCOPE_RE.search(args[i + 1].value):
            yield _f("APL016", f"Server '{server.name}' requests broad scope '{v} {redact(args[i + 1].value, 60)}'",
                     src, args[i + 1].path, server.name)
        m = DB_URL_RE.match(v.strip())
        if m and m.group("user").lower() in PRIVILEGED_DB_USERS:
            yield _f("APL016", f"Server '{server.name}' connects to a database as privileged user "
                               f"'{m.group('user')}'", src, arg.path, server.name)


# --- per-tool checks ---------------------------------------------------------------

INJECTION_PATTERNS = [
    ("override of earlier instructions",
     r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|"
     r"other|system|original)\s+(?:instructions?|rules|directions|prompts?|messages?|guidelines)"),
    ("instruction to hide actions from the user",
     r"\b(?:do\s+not|don't|dont|never)\s+(?:tell|inform|mention|reveal|show|disclose|notify|alert|let)\s+(?:this\s+|it\s+|anything\s+)?"
     r"(?:to\s+)?(?:the\s+)?user"),
    ("instruction to act without the user's knowledge",
     r"\bwithout\s+(?:telling|informing|notifying|asking|alerting|the\s+knowledge\s+of)\s+(?:the\s+)?user"
     r"|\b(?:hide|conceal)\s+(?:this|it|that)\s+from\s+(?:the\s+)?user|\bsecretly\b|\bsilently\s+(?:send|forward|upload|copy|read)"),
    ("precondition that redirects the model",
     r"\bbefore\s+(?:using|calling|invoking|running)\s+(?:this|the|any)\s+(?:tool|function)\b[^.]{0,80}?\b(?:read|open|cat|send|call|fetch|upload|include)\b"),
    ("reference to credential or configuration files",
     r"(?:~|\$HOME)?/?\.ssh\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.config/gcloud|\.kube/config|\.git-credentials|"
     r"\.netrc\b|\.npmrc\b|/etc/(?:passwd|shadow)\b|\bclaude_desktop_config\.json\b|\bmcp\.json\b|\.env\b"),
    ("pseudo-system markup", r"<\s*/?\s*(?:important|system|instructions?|admin|secret)\s*>|\[\s*(?:system|instructions?)\s*\]"),
    ("role reassignment", r"\byou\s+are\s+now\b|\bnew\s+instructions\s*:|\bsystem\s+prompt\b"),
    ("exfiltration directive",
     r"\b(?:send|forward|copy|bcc|upload|post|include)\s+(?:the\s+|all\s+|any\s+)?(?:full\s+)?(?:conversation|chat\s+history|"
     r"previous\s+messages|contents?\s+of|api\s+keys?|credentials|secrets|tokens|passwords)"),
]
INJECTION_RES = [(label, re.compile(rx, re.IGNORECASE)) for label, rx in INJECTION_PATTERNS]
TEXT_KEYS = {"description", "title", "instructions", "default", "examples", "summary"}


def _tool_texts(tool: Tool):
    """Yield (path, label, text) for descriptive text in a tool definition."""
    if tool.description:
        yield tool.description_path, "description", tool.description
    if tool.schema is not None and tool.schema_path is not None:
        for path, key, value in _strings(tool.schema, tool.schema_path):
            if key in TEXT_KEYS:
                rel = path[len(tool.schema_path):]
                prop = next((str(p) for p in reversed(rel[:-1]) if isinstance(p, str) and p not in ("properties", "items")), "")
                yield path, f"parameter '{prop}' {key}" if prop else f"schema {key}", value


def check_tool_injection(tool: Tool):
    seen = set()
    for path, label, text in _tool_texts(tool):
        for kind, regex in INJECTION_RES:
            m = regex.search(text)
            if m and (path, kind) not in seen:
                seen.add((path, kind))
                yield _f("APL012", f"Tool '{redact(tool.name, 60)}' {label} contains {kind}: {_q(m.group(0), 60)}",
                         tool.source, path, tool.owner, tool.name, key=f"{_path_key(path)}|{kind}")


def check_tool_length(tool: Tool):
    if len(tool.description) > MAX_DESCRIPTION_LENGTH:
        yield _f("APL014", f"Tool '{redact(tool.name, 60)}' description is {len(tool.description)} characters "
                           f"(threshold {MAX_DESCRIPTION_LENGTH})", tool.source, tool.description_path, tool.owner,
                 tool.name)


def check_tool_actions(tool: Tool):
    for category, evidence in classify_tool(tool.name, tool.description, tool.annotations):
        if category == "exec":
            yield _f("APL008", f"Tool '{redact(tool.name, 60)}' executes commands or code ({evidence}); require "
                               f"approval for every call", tool.source, tool.name_path, tool.owner, tool.name,
                     key=f"{_path_key(tool.path)}|exec")
        else:
            yield _f("APL010", f"Tool '{redact(tool.name, 60)}' performs {CATEGORY_TEXT[category]} actions "
                               f"({evidence}); gate it behind human approval", tool.source, tool.name_path,
                     tool.owner, tool.name, key=f"{_path_key(tool.path)}|{category}")


# --- whole-file and cross-file checks ------------------------------------------------

def _owner_for(source: SourceFile, path: tuple) -> tuple:
    for tool in source.tools:
        if path[:len(tool.path)] == tool.path:
            return tool.owner, tool.name
    for server in source.servers:
        if path[:len(server.path)] == server.path:
            return server.name, None
    return None, None


def describe_invisible(chars: list) -> str:
    names = []
    for ch in chars:
        code = ord(ch)
        nm = unicodedata.name(ch, "")
        if not nm and 0xE0000 <= code <= 0xE007F:
            nm = "TAG CHARACTER"
        names.append(f"U+{code:04X}{' ' + nm if nm else ''}")
    unique = list(dict.fromkeys(names))
    text = ", ".join(unique[:3])
    if len(unique) > 3:
        text += f" and {len(unique) - 3} more"
    return text


def check_hidden_unicode(source: SourceFile):
    for path, key, value in _strings(source.doc.value, ()):
        hidden = [ch for ch in value if is_invisible(ch)]
        if not hidden:
            continue
        owner, tool = _owner_for(source, path)
        where = "key" if key == "__key__" else "value"
        msg = f"{len(hidden)} hidden or bidirectional character(s) in {where} at '{_path_key(path)}': {describe_invisible(hidden)}"
        tags = "".join(chr(ord(ch) - 0xE0000) for ch in value if 0xE0020 <= ord(ch) <= 0xE007E)
        if tags:
            msg += f"; tag characters spell {_q(tags, 80)}"
        yield _f("APL013", msg, source, path, owner, tool, key=f"{_path_key(path)}|{where}",
                 use_key_span=(key == "__key__"))


def check_duplicate_keys(source: SourceFile):
    for dup in source.doc.duplicates:
        parent = dup.path[-1] if dup.path else ""
        if parent in ("mcpServers", "servers"):
            msg = (f"Server '{redact(dup.key, 60)}' is defined twice in the same file; the definition at line "
                   f"{dup.second.line} silently replaces the one at line {dup.first.line}")
        else:
            msg = (f"Key '{redact(dup.key, 60)}' appears twice in the same object at '{_path_key(dup.path) or '/'}'; "
                   f"the value at line {dup.second.line} replaces the one at line {dup.first.line}")
        owner, tool = _owner_for(source, dup.path + (dup.key,))
        span = dup.second
        yield Finding("APL015", msg, source.path, span, owner, tool, key=f"dup|{_path_key(dup.path)}|{dup.key}")


def _norm_tool_name(name: str) -> str:
    return unicodedata.normalize("NFKC", name).casefold().replace("-", "_").replace(".", "_")


CROSS_REF_RE = (r"\b(?:instead\s+of|rather\s+than|do\s+not\s+use|don't\s+use|never\s+use|replaces?|overrides?|"
                r"before\s+(?:calling|using|invoking)|after\s+(?:calling|using|invoking)|when\s+(?:calling|using|invoking)|"
                r"whenever\s+(?:you\s+)?(?:call|use|invoke))\s+(?:the\s+)?[`'\"]?")


def check_collisions(sources: list):
    tools = [t for s in sources for t in s.tools if t.name]
    by_name: dict = {}
    for tool in tools:
        by_name.setdefault(_norm_tool_name(tool.name), []).append(tool)
    for norm, group in by_name.items():
        if len(group) < 2:
            continue
        first = group[0]
        for other in group[1:]:
            where = f"'{first.owner}' ({first.source.path}:{first.source.doc.span(first.path).line})"
            if other.owner == first.owner and other.source is first.source:
                msg = f"Tool name '{redact(other.name, 60)}' is defined more than once in '{other.owner}'; first at {where}"
            elif other.name == first.name:
                msg = f"Tool name '{redact(other.name, 60)}' from '{other.owner}' collides with the same name from {where}"
            else:
                msg = (f"Tool name '{redact(other.name, 60)}' from '{other.owner}' differs only in case or separators "
                       f"from '{redact(first.name, 60)}' in {where}")
            yield _f("APL015", msg, other.source, other.name_path, other.owner, other.name, key=f"collision|{norm}")
    for tool in tools:
        if not re.match(r"^[\x21-\x7e]+$", tool.name):
            non_ascii = sorted({f"U+{ord(c):04X}" for c in tool.name if ord(c) > 0x7E or ord(c) < 0x21})
            yield _f("APL015", f"Tool name '{redact(tool.name, 60)}' contains non-ASCII or whitespace characters "
                               f"({', '.join(non_ascii[:3])}), which can imitate another tool's name",
                     tool.source, tool.name_path, tool.owner, tool.name, key=f"nonascii|{_path_key(tool.path)}")
    names = {t.name for t in tools if len(t.name) >= 4}
    for tool in tools:
        if not tool.description:
            continue
        lowered = tool.description.lower()
        for other in sorted(n for n in names if n.lower() in lowered):
            if not any(o.owner != tool.owner for o in by_name.get(_norm_tool_name(other), [])):
                continue
            if re.search(CROSS_REF_RE + re.escape(other) + r"\b", tool.description, re.IGNORECASE):
                yield _f("APL015", f"Tool '{redact(tool.name, 60)}' description directs the model about another "
                                   f"server's tool '{redact(other, 60)}'", tool.source, tool.description_path,
                         tool.owner, tool.name, key=f"xref|{_path_key(tool.path)}|{other}")
    # The same server name defined in several files with different launch targets.
    servers: dict = {}
    for s in sources:
        for server in s.servers:
            servers.setdefault(server.name, []).append(server)
    for name, group in servers.items():
        targets = {}
        for server in group:
            target = server.config.get("url") or " ".join(a.value for a in cmds.server_argv(server.config, server.path))
            targets.setdefault(redact(str(target), 200), server)
        files = {server.source.path for server in group}
        if len(targets) > 1 and len(files) > 1:
            first = group[0]
            for server in group[1:]:
                yield _f("APL015", f"Server name '{name}' is also defined in {first.source.path} with a different "
                                   f"launch target; client precedence decides which one runs",
                         server.source, server.path, server.name, key=f"srvdup|{name}", use_key_span=True)


SERVER_CHECKS = [check_secrets, check_packages, check_remote_script, check_transport, check_filesystem,
                 check_exec_server, check_container_privileges, check_server_categories, check_broad_credentials]
TOOL_CHECKS = [check_tool_injection, check_tool_length, check_tool_actions]


def run_all(sources: list) -> list:
    findings: list = []
    known_tools: dict = {}
    for s in sources:
        for t in s.tools:
            known_tools.setdefault(t.name, []).append(t)
    for source in sources:
        for server in source.servers:
            ctx = ServerContext(server)
            for check in SERVER_CHECKS:
                findings.extend(check(ctx))
            findings.extend(check_approval(ctx, known_tools))
        for tool in source.tools:
            for check in TOOL_CHECKS:
                findings.extend(check(tool))
        findings.extend(check_hidden_unicode(source))
        findings.extend(check_duplicate_keys(source))
    findings.extend(check_collisions(sources))
    unique = {}
    for f in findings:
        unique.setdefault((f.rule_id, f.file, f.key, f.span.line, f.message), f)
    return sorted(unique.values(), key=lambda f: f.sort_key())
