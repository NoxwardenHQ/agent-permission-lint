"""File discovery and extraction of MCP servers and tool definitions."""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass

from .jsonpos import JSONParseError, parse
from .model import Server, SourceFile, Tool

# File names recognised when walking a directory. Files passed explicitly are
# always read, whatever their name.
KNOWN_FILENAMES = {
    "claude_desktop_config.json",   # Claude Desktop
    ".mcp.json",                    # Claude Code (project scope), other clients
    "mcp.json",                     # Cursor (.cursor/mcp.json), VS Code (.vscode/mcp.json)
    "mcp_config.json",
    "mcp-config.json",
    "cline_mcp_settings.json",      # Cline
}
KNOWN_PATTERNS = ("*.mcp.json", "*.tools.json", "tools.json", "*-tools.json", "*_tools.json")
# settings.json is read only inside these directories.
SETTINGS_DIRS = {".gemini", ".vscode"}
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", "dist", "build", "site-packages"}
MAX_FILE_BYTES = 5 * 1024 * 1024


@dataclass
class LoadError:
    path: str
    message: str
    line: int = 1
    col: int = 1


def is_known_file(path: str) -> bool:
    name = os.path.basename(path)
    if name in KNOWN_FILENAMES:
        return True
    if name == "settings.json" and os.path.basename(os.path.dirname(path)) in SETTINGS_DIRS:
        return True
    return any(fnmatch.fnmatch(name, pattern) for pattern in KNOWN_PATTERNS)


def discover(paths: list) -> tuple:
    """Return (files, errors). Directories are walked for known file names."""
    files: list = []
    errors: list = []
    seen = set()
    for raw in paths:
        if os.path.isdir(raw):
            for root, dirs, names in os.walk(raw):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for name in sorted(names):
                    full = os.path.join(root, name)
                    if is_known_file(full) and not os.path.islink(full):
                        key = os.path.realpath(full)
                        if key not in seen:
                            seen.add(key)
                            files.append((full, False))
        elif os.path.isfile(raw):
            key = os.path.realpath(raw)
            if key not in seen:
                seen.add(key)
                files.append((raw, True))
        else:
            errors.append(LoadError(raw, "path does not exist"))
    return files, errors


def display_path(path: str) -> str:
    rel = os.path.relpath(path) if os.path.isabs(path) else os.path.normpath(path)
    if rel.startswith(".." + os.sep) or rel == "..":
        rel = os.path.abspath(path)
    return rel.replace(os.sep, "/")


def load_file(path: str, explicit: bool) -> tuple:
    """Parse one file. Returns (SourceFile or None, LoadError or None)."""
    shown = display_path(path)
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            return None, LoadError(shown, "file is larger than 5 MiB; skipped")
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except UnicodeDecodeError:
        return None, LoadError(shown, "file is not valid UTF-8")
    except OSError as exc:
        return None, LoadError(shown, f"cannot read file: {exc.strerror or exc}")
    try:
        doc = parse(text)
    except JSONParseError as exc:
        return None, LoadError(shown, f"invalid JSON: {exc.message}", exc.line, exc.col)
    source = SourceFile(path=shown, doc=doc, kind="")
    extract(source)
    if not source.servers and not source.tools:
        if explicit:
            return None, LoadError(shown, "no MCP server configuration or tool definitions recognised")
        return None, None
    source.kind = "mixed" if source.servers and source.tools else ("mcp-config" if source.servers else "tool-manifest")
    return source, None


# --- extraction ---------------------------------------------------------------

def _looks_like_server(value) -> bool:
    return isinstance(value, dict) and any(k in value for k in ("command", "url", "serverUrl", "httpUrl", "type"))


def extract(source: SourceFile) -> None:
    root = source.doc.value
    _walk(source, root, (), in_servers=False, depth=0)
    owner_default = os.path.splitext(os.path.basename(source.path))[0]
    _find_tools(source, root, (), owner_default, depth=0)


def _walk(source: SourceFile, node, path: tuple, in_servers: bool, depth: int) -> None:
    if depth > 12:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            child = path + (key,)
            if key in ("mcpServers", "servers") and isinstance(value, dict) and not in_servers:
                entries = {k: v for k, v in value.items() if isinstance(v, dict)}
                if key == "mcpServers" or any(_looks_like_server(v) for v in entries.values()):
                    for name, cfg in entries.items():
                        source.servers.append(Server(name, cfg, child + (name,), source, key))
                    continue
            _walk(source, value, child, in_servers, depth + 1)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            _walk(source, value, path + (i,), in_servers, depth + 1)


def _tool_shape(item) -> tuple | None:
    """Return (tool_dict, rel_path_of_tool_dict) if ``item`` looks like a tool definition."""
    if not isinstance(item, dict):
        return None
    if item.get("type") == "function" and isinstance(item.get("function"), dict):
        fn = item["function"]
        if isinstance(fn.get("name"), str):
            return fn, ("function",)
    if isinstance(item.get("name"), str) and any(
        k in item for k in ("description", "parameters", "inputSchema", "input_schema", "annotations")
    ):
        return item, ()
    return None


def _owner_label(node, default: str) -> str:
    if isinstance(node, dict):
        info = node.get("serverInfo")
        if isinstance(info, dict) and isinstance(info.get("name"), str):
            return info["name"]
        for key in ("server", "serverName", "server_name"):
            if isinstance(node.get(key), str):
                return node[key]
    return default


def _add_tools(source: SourceFile, items: list, path: tuple, owner: str) -> bool:
    shaped = [(_tool_shape(item), i) for i, item in enumerate(items)]
    if not shaped or not any(s for s, _ in shaped):
        return False
    for shape, i in shaped:
        if not shape:
            continue
        tool, rel = shape
        tpath = path + (i,) + rel
        schema_key = next((k for k in ("inputSchema", "input_schema", "parameters") if k in tool), None)
        name = tool.get("name", "")
        desc = tool.get("description") if isinstance(tool.get("description"), str) else ""
        annotations = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        source.tools.append(Tool(
            name=name,
            description=desc,
            schema=tool.get(schema_key) if schema_key else None,
            annotations=annotations,
            path=tpath,
            name_path=tpath + ("name",),
            description_path=tpath + ("description",) if "description" in tool else None,
            schema_path=tpath + (schema_key,) if schema_key else None,
            owner=owner,
            source=source,
        ))
    return True


def _find_tools(source: SourceFile, node, path: tuple, owner: str, depth: int) -> None:
    if depth > 8:
        return
    if isinstance(node, list):
        if _add_tools(source, node, path, owner):
            return
        for i, value in enumerate(node):
            _find_tools(source, value, path + (i,), owner, depth + 1)
    elif isinstance(node, dict):
        owner = _owner_label(node, owner)
        for key, value in node.items():
            if key in ("mcpServers",):
                continue
            if key in ("tools", "functions") and isinstance(value, list):
                if _add_tools(source, value, path + (key,), owner):
                    continue
            if isinstance(value, (dict, list)):
                _find_tools(source, value, path + (key,), owner, depth + 1)
