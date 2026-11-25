from contextlib import asynccontextmanager
from importlib.metadata import version as pkg_version

from mcp.server import MCPServer
from src.core.config.settings import get_settings
from src.core.logging_config import setup_logging
from src.core.services.aggregator import AggregatorPoller, AggregatorService
from src.integrations.elasticsearch.service import ElasticsearchService
from src.mcp.tools.health_check import register_health_check


@asynccontextmanager
async def lifespan(server: MCPServer): 
    settings = get_settings()
    setup_logging(settings=settings)
    es = ElasticsearchService(settings=settings)
    await es.connect()
    poller = AggregatorPoller(AggregatorService(es))
    poller.start()
    try:
        yield {"es": es, "poller": poller}  
    finally:
        poller.stop()
        await es.close()
    
def create_server() -> MCPServer:
    server = MCPServer(
            name = "ai-soc-mcp",
            version = pkg_version("ai-soc-project"),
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