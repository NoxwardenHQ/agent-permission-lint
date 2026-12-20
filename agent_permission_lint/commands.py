"""Interpretation of stdio server launch commands.

Turns ``command`` + ``args`` into a list of invocations, looking through
wrappers such as ``env``, ``sudo``, ``cmd /c`` and ``sh -c "..."``, and
provides parsers for the package launchers and container runtimes that MCP
servers are commonly started with.
"""

from __future__ import annotations

import ntpath
import posixpath
import re
import shlex
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Arg:
    value: str
    path: tuple  # JSON path of the string this token came from


@dataclass
class Invocation:
    program: str  # normalised basename, e.g. "npx", "docker"
    args: list  # list[Arg], excluding the program itself
    program_arg: Arg
    inline: bool = False  # came from a shell -c script
    wrappers: list = field(default_factory=list)  # e.g. ["sudo -E"]


def program_name(value: str) -> str:
    base = ntpath.basename(posixpath.basename(value.strip())).lower()
    for suffix in (".exe", ".cmd", ".bat", ".ps1"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    return base


def server_argv(config: dict, base_path: tuple) -> list:
    """Return the launch command of a stdio server as a list of Arg."""
    command = config.get("command")
    args = config.get("args")
    argv: list = []
    if isinstance(command, str) and command.strip():
        cmd_path = base_path + ("command",)
        if not isinstance(args, list) and any(ch.isspace() for ch in command.strip()):
            try:
                parts = shlex.split(command, posix=True)
            except ValueError:
                parts = command.split()
            argv.extend(Arg(p, cmd_path) for p in parts)
        else:
            argv.append(Arg(command.strip(), cmd_path))
    if isinstance(args, list):
        for i, item in enumerate(args):
            if isinstance(item, (str, int, float)) and not isinstance(item, bool):
                argv.append(Arg(str(item), base_path + ("args", i)))
    return argv


SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "ash"}
POWERSHELLS = {"powershell", "pwsh"}
_OPERATORS = {"&&", "||", ";", "|", "&", "|&", ";;", "(", ")"}


def _split_script(script: Arg) -> list:
    """Split a shell script string into simple commands (lists of Arg)."""
    try:
        lexer = shlex.shlex(script.value, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = script.value.split()
    commands: list = [[]]
    for tok in tokens:
        if tok in _OPERATORS or set(tok) <= set("&|;()"):
            if commands[-1]:
                commands.append([])
            continue
        commands[-1].append(Arg(tok, script.path))
    return [c for c in commands if c]


def invocations(argv: list, inline: bool = False, depth: int = 0) -> list:
    """Expand an argv into the invocations it performs."""
    if not argv or depth > 4:
        return []
    wrappers: list = []
    i = 0
    while i < len(argv):
        prog = program_name(argv[i].value)
        rest = argv[i + 1:]
        if prog == "env":
            i += 1
            while i < len(argv) and (argv[i].value.startswith("-") or "=" in argv[i].value):
                if argv[i].value in ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"):
                    i += 1
                i += 1
            continue
        if prog in ("sudo", "doas"):
            i += 1
            while i < len(argv) and argv[i].value.startswith("-"):
                flag = argv[i].value
                if flag in ("-E", "--preserve-env") or flag.startswith("--preserve-env="):
                    wrappers.append(f"{prog} {flag}")
                if flag in ("-u", "-g", "-U", "-C", "-h", "-p", "-r", "-t", "-D"):
                    i += 1
                i += 1
            continue
        if prog in ("nohup", "exec", "command", "time", "nice", "stdbuf", "caffeinate"):
            i += 1
            continue
        if prog == "cmd" and rest and rest[0].value.lower() in ("/c", "/k", "/s"):
            i += 2
            while i < len(argv) and argv[i].value.lower() in ("/c", "/k", "/s", "/q", "/d"):
                i += 1
            continue
        if prog == "wsl":
            i += 1
            while i < len(argv) and argv[i].value.startswith("-"):
                if argv[i].value in ("-d", "--distribution", "-u", "--user", "--cd"):
                    i += 1
                i += 1
            continue
        if prog in SHELLS or prog in POWERSHELLS:
            script_idx = None
            for j, a in enumerate(rest):
                v = a.value
                if prog in SHELLS and v.startswith("-") and not v.startswith("--") and "c" in v[1:]:
                    script_idx = j + 1
                    break
                if prog in POWERSHELLS and v.lower() in ("-c", "-command", "/c", "-commandwithargs"):
                    script_idx = j + 1
                    break
            if script_idx is not None and script_idx < len(rest):
                script = rest[script_idx]
                result: list = [Invocation(prog, rest, argv[i], inline, list(wrappers))]
                for cmd in _split_script(script):
                    result.extend(invocations(cmd, inline=True, depth=depth + 1))
                return result
        break
    if i >= len(argv):
        return []
    return [Invocation(program_name(argv[i].value), argv[i + 1:], argv[i], inline, wrappers)]


REMOTE_PIPE_RE = re.compile(
    r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?"
    r"(?:ba|z|da|k)?sh\b"
    r"|\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;&]*\|\s*(?:iex|invoke-expression|python3?|node|perl|ruby)\b"
    r"|(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b"
    r"|(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b",
    re.IGNORECASE,
)


def remote_pipe(text: str) -> bool:
    return bool(REMOTE_PIPE_RE.search(text))


# --- package specifications -------------------------------------------------

_SEMVER_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?$")
_PEP440_EXACT = re.compile(r"^\d+(?:\.\d+)*(?:(?:a|b|rc|\.post|\.dev)\d+)*(?:\+[0-9A-Za-z.]+)?$")
_GIT_SHA = re.compile(r"[0-9a-f]{40}$")


def _is_local(spec: str) -> bool:
    return spec.startswith((".", "/", "~", "file:", "\\")) or re.match(r"^[A-Za-z]:[\\/]", spec) is not None or (
        spec.endswith((".whl", ".tar.gz", ".tgz", ".zip")) and "://" not in spec
    )


def _git_ref_pinned(spec: str) -> bool:
    ref = ""
    if "#" in spec:
        ref = spec.rsplit("#", 1)[1]
    elif re.search(r"\.git@|@[0-9a-f]{7,40}$", spec):
        ref = spec.rsplit("@", 1)[1]
    ref = ref.split("&")[0].replace("commit=", "").replace("egg=", "")
    return bool(_GIT_SHA.match(ref))


def npm_spec_problem(spec: str) -> str | None:
    """Return why an npm package spec is not pinned, or None if it is pinned or local."""
    spec = spec.strip()
    if not spec or _is_local(spec):
        return None
    if spec.startswith(("git+", "git:", "github:", "gitlab:", "bitbucket:")) or "://" in spec:
        return None if _git_ref_pinned(spec) else "git or URL source without a commit hash"
    if spec.startswith("@"):
        name, _, version = spec[1:].partition("@")
    else:
        name, _, version = spec.partition("@")
    if not name:
        return None
    if not version:
        return "no version"
    if _SEMVER_EXACT.match(version):
        return None
    if version in ("latest", "next", "*", "x", "canary", "beta", "alpha"):
        return f"floating tag '{version}'"
    return f"version range or tag '{version}'"


def python_spec_problem(spec: str, at_version_allowed: bool = False) -> str | None:
    """Return why a Python requirement or uvx spec is not pinned, or None."""
    spec = spec.strip()
    if not spec or _is_local(spec):
        return None
    if spec.startswith("git+") or "://" in spec or " @ " in spec:
        return None if _git_ref_pinned(spec) else "git or URL source without a commit hash"
    spec_nomarker = spec.split(";", 1)[0].strip()
    m = re.search(r"===?\s*([^,\s]+)\s*$", spec_nomarker)
    if m and "," not in spec_nomarker and "*" not in m.group(1):
        return None
    if at_version_allowed and "@" in spec_nomarker:
        version = spec_nomarker.rsplit("@", 1)[1]
        if version == "latest":
            return "floating tag 'latest'"
        if _PEP440_EXACT.match(version):
            return None
        return f"version '{version}' is not exact"
    if re.search(r"[<>~!=]=?|\*", spec_nomarker):
        return "version range"
    return "no version"


# --- launchers --------------------------------------------------------------

@dataclass
class PackageRef:
    ecosystem: str  # npm, pypi, container
    spec: str
    arg: Arg
    problem: str | None
    launcher: str


NPX_VALUE_FLAGS = {"-p", "--package", "--registry", "--cache", "--prefix", "--userconfig", "--node-options", "-w", "--workspace"}
NPX_LIKE = {"npx", "bunx", "pnpx"}


def _npx_like(args: list, launcher: str) -> list:
    refs = []
    explicit = False
    i = 0
    while i < len(args):
        v = args[i].value
        if v == "--":
            i += 1
            break
        if v.startswith("--package="):
            spec = v.split("=", 1)[1]
            refs.append(PackageRef("npm", spec, args[i], npm_spec_problem(spec), launcher))
            explicit = True
        elif v in ("-p", "--package") and i + 1 < len(args):
            spec = args[i + 1].value
            refs.append(PackageRef("npm", spec, args[i + 1], npm_spec_problem(spec), launcher))
            explicit = True
            i += 1
        elif v in NPX_VALUE_FLAGS:
            i += 1
        elif v in ("-c", "--call"):
            return refs
        elif not v.startswith("-"):
            break
        i += 1
    if not explicit and i < len(args):
        spec = args[i].value
        refs.append(PackageRef("npm", spec, args[i], npm_spec_problem(spec), launcher))
    return refs


UV_VALUE_FLAGS = {
    "--from", "--with", "--with-editable", "--with-requirements", "-p", "--python", "--index", "--index-url",
    "--extra-index-url", "--default-index", "-f", "--find-links", "--cache-dir", "--config-file", "--directory",
    "--project", "--env-file", "--refresh-package", "--reinstall-package", "--upgrade-package", "--index-strategy",
    "--keyring-provider", "--resolution", "--prerelease", "--exclude-newer", "--python-preference", "--color",
    "--link-mode", "-c", "--constraints", "--overrides", "-w", "--build-constraints", "--no-binary-package",
    "--no-build-package", "--allow-insecure-host",
}


def _uvx(args: list, launcher: str) -> list:
    refs = []
    from_given = False
    i = 0
    while i < len(args):
        v = args[i].value
        flag, eq, inline_val = v.partition("=")
        if v == "--":
            i += 1
            break
        if flag in ("--from", "--with") and (eq or i + 1 < len(args)):
            target = args[i] if eq else args[i + 1]
            spec = inline_val if eq else target.value
            for part in spec.split(","):
                refs.append(PackageRef("pypi", part, target, python_spec_problem(part, at_version_allowed=True), launcher))
            if flag == "--from":
                from_given = True
            i += 1 if eq else 2
            continue
        if flag in UV_VALUE_FLAGS:
            i += 1 if eq else 2
            continue
        if not v.startswith("-"):
            break
        i += 1
    if not from_given and i < len(args):
        spec = args[i].value
        refs.append(PackageRef("pypi", spec, args[i], python_spec_problem(spec, at_version_allowed=True), launcher))
    return refs


def _pipx_run(args: list, launcher: str) -> list:
    refs = []
    spec_given = False
    i = 0
    while i < len(args):
        v = args[i].value
        flag, eq, inline_val = v.partition("=")
        if flag == "--spec" and (eq or i + 1 < len(args)):
            target = args[i] if eq else args[i + 1]
            spec = inline_val if eq else target.value
            refs.append(PackageRef("pypi", spec, target, python_spec_problem(spec), launcher))
            spec_given = True
            i += 1 if eq else 2
            continue
        if flag in ("--python", "--index-url", "-i", "--pip-args", "--backend") and not eq:
            i += 2
            continue
        if not v.startswith("-"):
            break
        i += 1
    if not spec_given and i < len(args):
        spec = args[i].value
        refs.append(PackageRef("pypi", spec, args[i], python_spec_problem(spec), launcher))
    return refs


PIP_VALUE_FLAGS = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t",
                   "--target", "--prefix", "--root", "-f", "--find-links", "--python", "--platform", "--src",
                   "--trusted-host", "--cache-dir", "--log", "--report", "--upgrade-strategy", "--only-binary",
                   "--no-binary", "--progress-bar", "--implementation", "--abi", "--python-version"}


def _pip_install(args: list, launcher: str) -> list:
    refs = []
    if any(a.value == "--require-hashes" for a in args):
        return refs
    i = 0
    while i < len(args):
        v = args[i].value
        if v in ("-e", "--editable"):
            i += 2
            continue
        if v in PIP_VALUE_FLAGS:
            i += 2
            continue
        if not v.startswith("-"):
            refs.append(PackageRef("pypi", v, args[i], python_spec_problem(v), launcher))
        i += 1
    return refs


def package_refs(inv: Invocation) -> list:
    """Package and image references fetched by an invocation."""
    prog, args = inv.program, inv.args
    values = [a.value for a in args]
    if prog in NPX_LIKE:
        return _npx_like(args, prog)
    if prog in ("npm", "pnpm", "yarn", "bun") and values:
        sub = values[0]
        if (prog == "npm" and sub in ("exec", "x")) or (prog in ("pnpm", "yarn") and sub == "dlx") or (prog == "bun" and sub == "x"):
            return _npx_like(args[1:], f"{prog} {sub}")
    if prog == "uvx":
        return _uvx(args, "uvx")
    if prog == "uv" and len(values) >= 2 and values[0] == "tool" and values[1] == "run":
        return _uvx(args[2:], "uv tool run")
    if prog == "uv" and len(values) >= 2 and values[0] == "pip" and values[1] == "install":
        return _pip_install(args[2:], "uv pip install")
    if prog == "pipx" and values and values[0] == "run":
        return _pipx_run(args[1:], "pipx run")
    if re.match(r"^pip(?:3(?:\.\d+)?)?$", prog) and values and values[0] == "install":
        return _pip_install(args[1:], prog + " install")
    if re.match(r"^python(?:3(?:\.\d+)?)?$", prog) and len(values) >= 3 and values[0] == "-m" and values[1] == "pip" and values[2] == "install":
        return _pip_install(args[3:], "python -m pip install")
    container = parse_container_run(inv)
    if container and container.image:
        return [PackageRef("container", container.image.value, container.image, image_problem(container.image.value), f"{prog} run")]
    return []


# --- containers ---------------------------------------------------------------

DOCKER_VALUE_FLAGS = {
    "-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net", "--env-file", "-w",
    "--workdir", "--mount", "-u", "--user", "--entrypoint", "--platform", "--cap-add", "--cap-drop", "--pull",
    "-l", "--label", "-m", "--memory", "--cpus", "--add-host", "--device", "--security-opt", "--tmpfs",
    "-h", "--hostname", "--ipc", "--pid", "--uts", "--userns", "--restart", "--runtime", "--ulimit", "--dns",
    "--gpus", "--log-driver", "--log-opt", "--label-file", "--cidfile", "--group-add", "--expose", "--link",
    "--memory-swap", "--shm-size", "--stop-signal", "--stop-timeout", "--health-cmd", "--volumes-from",
    "--cgroupns", "--cgroup-parent", "--sysctl", "--mac-address", "--ip", "--ip6", "--isolation", "--attach",
    "-a", "--secret", "--arch", "--os", "--variant", "--annotation",
}
CONTAINER_RUNTIMES = {"docker", "podman", "nerdctl", "finch"}


@dataclass
class ContainerRun:
    image: Arg | None
    options: list  # list of (flag, value Arg or None, flag Arg)


def parse_container_run(inv: Invocation) -> ContainerRun | None:
    if inv.program not in CONTAINER_RUNTIMES:
        return None
    args = inv.args
    idx = 0
    if idx < len(args) and args[idx].value == "container":
        idx += 1
    if idx >= len(args) or args[idx].value not in ("run", "create"):
        return None
    idx += 1
    options = []
    while idx < len(args):
        a = args[idx]
        v = a.value
        if v == "--":
            idx += 1
            break
        if not v.startswith("-") or v == "-":
            break
        if v.startswith("--") and "=" in v:
            flag, val = v.split("=", 1)
            options.append((flag, Arg(val, a.path), a))
            idx += 1
            continue
        if v in DOCKER_VALUE_FLAGS and idx + 1 < len(args):
            options.append((v, args[idx + 1], a))
            idx += 2
            continue
        if re.match(r"^-[a-zA-Z]{2,}$", v) and v[-1] in "evpuwlmh" and idx + 1 < len(args):
            # combined short flags such as -it or -ve: the last one may take a value
            options.append(("-" + v[-1], args[idx + 1], a))
            for ch in v[1:-1]:
                options.append(("-" + ch, None, a))
            idx += 2
            continue
        options.append((v, None, a))
        idx += 1
    image = args[idx] if idx < len(args) else None
    return ContainerRun(image, options)


def image_problem(image: str) -> str | None:
    """'unpinned' problems for APL003, 'tag-only' for APL004, None when pinned by digest."""
    image = image.strip()
    if "@sha256:" in image or "@sha512:" in image:
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "no tag (defaults to 'latest')"
    tag = last.rsplit(":", 1)[1]
    if tag in ("latest", "main", "master", "edge", "nightly", "dev"):
        return f"floating tag '{tag}'"
    return "tag-only"


def mount_source(flag: str, value: str) -> str | None:
    """Host path of a -v/--volume or --mount option."""
    if flag in ("-v", "--volume"):
        # host:container[:opts]; keep Windows drive letters together
        m = re.match(r"^([A-Za-z]:[\\/][^:]*|[^:]*)(?::|$)", value)
        return m.group(1) if m else None
    if flag == "--mount":
        for part in value.split(","):
            k, _, v = part.partition("=")
            if k in ("source", "src"):
                return v
    return None
