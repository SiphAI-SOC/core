from datetime import UTC, datetime

from mcp.server.mcpserver.context import Context

from mcp.server import MCPServer
from src.mcp.handlers.errors import to_tool_error


def register_health_check(server: MCPServer) -> None:
    @server.tool()          # function signature → inputSchema
    async def health_check(context: Context) -> dict:
        """ES cluster health, status, version, timestamp döner."""
        es = context.request_context.lifespan_context["es"]   # lifespan'daki ES
        try:
            health = await es.health_check()  
            info = await es.client.info()
            version = info["version"]["number"]
            return {
                "status": health.get("status"),  
                "nodes": health.get("number_of_nodes"),
                "version": version,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        except Exception as e:  # noqa: BLE001
            return to_tool_error(e, "health_check")



