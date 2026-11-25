import pytest

from siphai_core.mcp.server import create_server


@pytest.mark.asyncio
async def test_create_server_registers_health_check() -> None:
    server = create_server()
    tools = await server.list_tools()
    assert "health_check" in [t.name for t in tools]
