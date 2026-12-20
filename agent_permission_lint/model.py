"""Data types shared by the loader, the checks and the reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .jsonpos import Document, Span

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES, start=1)}


@dataclass
class SourceFile:
    """One parsed input file."""

    path: str  # path as given or discovered, used in reports
    doc: Document
    kind: str  # "mcp-config", "tool-manifest" or "mixed"
    servers: list = field(default_factory=list)
    tools: list = field(default_factory=list)


@dataclass
class Server:
    """One MCP server entry from a client configuration file."""

    name: str
    config: dict
    path: tuple  # JSON path of the server object
    source: SourceFile
    container_key: str  # "mcpServers" or "servers"

    def span(self, *rel: Any) -> Span:
        return self.source.doc.span(self.path + tuple(rel))


@dataclass
class Tool:
    """One tool definition from a tool manifest (MCP, OpenAI or Anthropic shape)."""

    name: str
    description: str
    schema: Any
    annotations: dict
    path: tuple  # JSON path of the tool object
    name_path: tuple | None
    description_path: tuple | None
    schema_path: tuple | None
    owner: str  # server or manifest label used for collision reports
    source: SourceFile

    def span(self, rel_path: tuple | None = None) -> Span:
        return self.source.doc.span(rel_path if rel_path is not None else self.path)


@dataclass
class Finding:
    rule_id: str
    message: str
    file: str
    span: Span
    server: str | None = None
    tool: str | None = None
    key: str = ""  # stable discriminator for fingerprints; never a secret value

    def sort_key(self) -> tuple:
        return (self.file, self.span.line, self.span.col, self.rule_id, self.message)
