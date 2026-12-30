"""Wazuh EDR provider with Elasticsearch ECS telemetry fallback."""

from __future__ import annotations

from typing import Any

import httpx
import structlog

from siphai_core.core.config.settings import Settings
from siphai_core.core.interfaces.soc_providers import EDRProvider
from siphai_core.integrations.elasticsearch.logs import SIEMLogService
from siphai_core.integrations.external import status_error


class WazuhEDRProvider(EDRProvider):
    """EDR provider backed by the Wazuh Manager REST API with SIEMLogService fallback."""

    def __init__(
        self,
        settings: Settings,
        siem_logs: SIEMLogService | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.siem_logs = siem_logs
        self.base_url = settings.wazuh_api_url.rstrip("/")
        self.enabled = bool(
            self.base_url and settings.wazuh_api_username and settings.wazuh_api_password
        )
        self.client = (
            client
            if client is not None
            else httpx.AsyncClient(verify=settings.wazuh_verify_ssl, timeout=20)
        )
        self._owns_client = client is None
        self._token: str | None = None

    async def close(self) -> None:
        if self._owns_client:
            await self.client.aclose()

    async def _authenticate(self) -> tuple[str | None, dict[str, Any] | None]:
        if self._token:
            return self._token, None
        url = f"{self.base_url}/security/user/authenticate"
        try:
            response = await self.client.post(
                url,
                auth=(self.settings.wazuh_api_username, self.settings.wazuh_api_password),
            )
            response.raise_for_status()
            token = response.json().get("data", {}).get("token")
            if not token:
                return None, {"source": "wazuh", "error": "parse_error"}
            self._token = str(token)
            return self._token, None
        except httpx.HTTPStatusError as e:
            return None, {"source": "wazuh", "error": status_error(e.response.status_code)}
        except httpx.TimeoutException:
            return None, {"source": "wazuh", "error": "timeout"}
        except httpx.RequestError as e:
            structlog.get_logger().warning("Wazuh auth network error", error=str(e))
            return None, {"source": "wazuh", "error": "network"}

    async def _wazuh_get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        token, err = await self._authenticate()
        if err is not None:
            return None, err
        url = f"{self.base_url}{path}"
        try:
            response = await self.client.get(
                url,
                headers={"Authorization": f"Bearer {token}"},
                params=params,
            )
            if response.status_code == 401:
                self._token = None
                token, err = await self._authenticate()
                if err is not None:
                    return None, err
                response = await self.client.get(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    params=params,
                )
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                return None, {"source": "wazuh", "error": "parse_error"}
            return data, None
        except httpx.HTTPStatusError as e:
            return None, {"source": "wazuh", "error": status_error(e.response.status_code)}
        except httpx.TimeoutException:
            return None, {"source": "wazuh", "error": "timeout"}
        except httpx.RequestError as e:
            structlog.get_logger().warning("Wazuh request error", path=path, error=str(e))
            return None, {"source": "wazuh", "error": "network"}

    def _not_configured(self, action: str | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"source": "wazuh", "error": "integration_not_configured"}
        if action:
            payload["action"] = action
        return payload

    async def _es_fallback(
        self,
        query: str,
        index: str = "logs-*,wazuh-alerts-*",
        time_range: str = "24h",
        limit: int = 100,
    ) -> dict[str, Any]:
        if self.siem_logs is None:
            return self._not_configured()
        res = await self.siem_logs.query_logs(
            query=query,
            index=index,
            time_range=time_range,
            limit=limit,
        )
        if "error" in res:
            return {"source": "wazuh_es_fallback", "error": res["error"]}
        return {
            "source": "wazuh_es_fallback",
            "total": res.get("total", 0),
            "count": res.get("count", 0),
            "events": res.get("logs", []),
        }

    async def get_host_details(self, host_or_agent_id: str) -> dict[str, Any]:
        target = host_or_agent_id.strip()
        if self.enabled:
            data, err = await self._wazuh_get("/agents", params={"search": target, "limit": 10})
            if err is not None:
                return err
            items = (data or {}).get("data", {}).get("affected_items", [])
            return {"source": "wazuh", "query": target, "count": len(items), "agents": items}

        return await self._es_fallback(
            query=f'host.name:"{target}" OR agent.id:"{target}" OR agent.name:"{target}"',
            limit=20,
        )

    async def get_process_tree(self, host_id: str, pid_or_time_range: str) -> dict[str, Any]:
        if self.enabled:
            data, err = await self._wazuh_get(
                f"/syscollector/{host_id.strip()}/processes",
                params={"limit": 200},
            )
            if err is not None:
                return err
            items = (data or {}).get("data", {}).get("affected_items", [])
            return {"source": "wazuh", "host_id": host_id, "count": len(items), "processes": items}

        target = pid_or_time_range.strip()
        if target.isdigit():
            q = (
                f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND '
                f'(process.pid:{target} OR process.parent.pid:{target})'
            )
            time_range = "7d"
        else:
            q = f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND _exists_:process.name'
            time_range = target or "24h"
        return await self._es_fallback(query=q, time_range=time_range, limit=200)

    async def list_running_processes(self, host_id: str, limit: int = 100) -> dict[str, Any]:
        clamped = max(1, min(limit, 500))
        if self.enabled:
            data, err = await self._wazuh_get(
                f"/syscollector/{host_id.strip()}/processes",
                params={"limit": clamped},
            )
            if err is not None:
                return err
            items = (data or {}).get("data", {}).get("affected_items", [])
            return {"source": "wazuh", "host_id": host_id, "count": len(items), "processes": items}

        return await self._es_fallback(
            query=f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND _exists_:process.name',
            limit=clamped,
        )

    async def get_host_network_connections(self, host_id: str, limit: int = 100) -> dict[str, Any]:
        clamped = max(1, min(limit, 500))
        if self.enabled:
            data, err = await self._wazuh_get(
                f"/syscollector/{host_id.strip()}/ports",
                params={"limit": clamped},
            )
            if err is not None:
                return err
            items = (data or {}).get("data", {}).get("affected_items", [])
            return {"source": "wazuh", "host_id": host_id, "count": len(items), "connections": items}

        return await self._es_fallback(
            query=(
                f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND '
                "(event.category:network OR _exists_:destination.ip)"
            ),
            limit=clamped,
        )

    async def get_file_metadata(self, host_id: str, path_or_hash: str) -> dict[str, Any]:
        if self.siem_logs is not None:
            return await self._es_fallback(
                query=(
                    f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND '
                    f'(file.path:"{path_or_hash}" OR file.hash.sha256:"{path_or_hash}" OR file.hash.md5:"{path_or_hash}")'
                ),
                time_range="7d",
                limit=50,
            )
        return self._not_configured("get_file_metadata")

    async def list_installed_software(self, host_id: str, limit: int = 100) -> dict[str, Any]:
        clamped = max(1, min(limit, 500))
        if self.enabled:
            data, err = await self._wazuh_get(
                f"/syscollector/{host_id.strip()}/packages",
                params={"limit": clamped},
            )
            if err is not None:
                return err
            items = (data or {}).get("data", {}).get("affected_items", [])
            return {"source": "wazuh", "host_id": host_id, "count": len(items), "packages": items}

        return await self._es_fallback(
            query=f'(host.name:"{host_id}" OR agent.id:"{host_id}") AND _exists_:package.name',
            time_range="7d",
            limit=clamped,
        )

    def _containment_response(
        self,
        action: str,
        host_id: str,
        reason: str,
        *,
        dry_run: bool,
        target: dict[str, Any],
    ) -> dict[str, Any]:
        if dry_run:
            return {
                "source": "wazuh",
                "action": action,
                "dry_run": True,
                "host_id": host_id,
                "reason": reason,
                "target": target,
                "status": "preview",
                "configured": self.enabled,
            }
        if not self.enabled:
            return {
                "source": "wazuh",
                "action": action,
                "dry_run": False,
                "host_id": host_id,
                "error": "integration_not_configured",
            }
        return {
            "source": "wazuh",
            "action": action,
            "dry_run": False,
            "host_id": host_id,
            "reason": reason,
            "target": target,
            "error": "active_response_not_enabled",
        }

    async def kill_process(
        self,
        host_id: str,
        pid: int,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return self._containment_response(
            "kill_process", host_id, reason, dry_run=dry_run, target={"pid": pid}
        )

    async def quarantine_file(
        self,
        host_id: str,
        path_or_hash: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return self._containment_response(
            "quarantine_file",
            host_id,
            reason,
            dry_run=dry_run,
            target={"path_or_hash": path_or_hash},
        )

    async def isolate_host(
        self,
        host_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return self._containment_response(
            "isolate_host", host_id, reason, dry_run=dry_run, target={}
        )

    async def unisolate_host(
        self,
        host_id: str,
        reason: str,
        *,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        return self._containment_response(
            "unisolate_host", host_id, reason, dry_run=dry_run, target={}
        )
