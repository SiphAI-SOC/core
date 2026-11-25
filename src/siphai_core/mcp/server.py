from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from importlib.metadata import version as pkg_version
from typing import Any

from mcp.server import MCPServer

from siphai_core.core.config.settings import get_settings
from siphai_core.core.interfaces.alert_provider import ElasticsearchAlertProvider
from siphai_core.core.logging_config import setup_logging
from siphai_core.core.services.aggregator import AggregatorPoller, AggregatorService
from siphai_core.integrations.elasticsearch.service import ElasticsearchService
from siphai_core.mcp.tools.health_check import register_health_check


@asynccontextmanager
async def lifespan(server: MCPServer) -> AsyncIterator[dict[str, Any]]:
    settings = get_settings()
    setup_logging(settings=settings)
    es = ElasticsearchService(settings=settings)
    await es.connect()
    poller = AggregatorPoller(AggregatorService(es, alert_provider=ElasticsearchAlertProvider(es)))
    poller.start()
    try:
        yield {"es": es, "poller": poller}  
    finally:
        poller.stop()
        await es.close()
    
def create_server() -> MCPServer:
    server = MCPServer(
            name = "ai-soc-mcp",
            version = pkg_version("siphai-core"),
            description="AI-SOC Triage MCP server",
            lifespan=lifespan,
            log_level="INFO",
        )
    register_health_check(server)
    return server

def run(server: MCPServer) -> None:
    settings = get_settings()
    if settings.mcp_transport == "http":
        server.run(transport="streamable-http", host="0.0.0.0", port=settings.mcp_server_port)
    else:
        server.run(transport="stdio")

if __name__ == "__main__":
    run(create_server())