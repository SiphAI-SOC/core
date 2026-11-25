from datetime import UTC, datetime

from mcp.server import MCPServer
from mcp.server.mcpserver.context import Context

from siphai_core.mcp.handlers.errors import to_tool_error


async def _health_payload(es) -> dict:
    """ES'ten health/status/version alır, tool payload'ını kurar."""
    health = await es.health_check()  # {"status":..., "number_of_nodes":...}
    info = await es.client.info()  # {"version": {"number": "8.10.0", ...}, ...}
    return {
        "status": health["status"],
        "number_of_nodes": health["number_of_nodes"],
        "version": info["version"]["number"],
        "timestamp": datetime.now(UTC).isoformat(),
    }


def register_health_check(server: MCPServer) -> None:
    @server.tool()  # function signature → inputSchema
    async def health_check(context: Context) -> dict:
        es = context.request_context.lifespan_context["es"]
        try:
            return await _health_payload(es)
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "health_check")
