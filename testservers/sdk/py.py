"""A plain server on the official Python SDK, 1.x or 2.x. Usage: python py.py [port]"""
import sys
from enum import Enum
from typing import Optional

try:
    from mcp.server import MCPServer as Server  # 2.x
    new = True
except ImportError:
    from mcp.server.fastmcp import FastMCP as Server  # 1.x
    new = False

port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
server = Server("notes", port=port) if port and not new else Server("notes")


class Kind(Enum):
    a = "a"
    b = "b"


@server.tool()
def search(query: str, limit: int = 10, tags: Optional[list[str]] = None, kind: Optional[Kind] = None) -> list[str]:
    """Find notes."""
    return []


@server.resource("notes://all")
def notes() -> str:
    return ""


if not port:
    server.run()
elif new:
    server.run(transport="streamable-http", port=port)
else:
    server.run(transport="streamable-http")
