from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

import structlog
from elasticsearch import AsyncElasticsearch
from elasticsearch.exceptions import NotFoundError

# alert_provider.py'deki ALERTS_INDEX ile aynı olmalı — circular import
# yüzünden oradan import edemiyoruz, buraya da tanımlıyoruz.
ALERTS_INDEX = ".alerts-*"

CASE_API_KEY_NAME = "siphai-case-writer"
CASE_API_KEY_ENV_VAR = "ELASTICSEARCH_CASE_API_KEY"


def _persist_env_var(env_path: str | Path, key: str, value: str) -> None:
    """.env dosyasında KEY=value satırını günceller; yoksa dosyanın sonuna ekler.
    Değer asla loglanmaz."""
    path = Path(env_path)
    pattern = re.compile(rf"^{re.escape(key)}=.*$", re.MULTILINE)
    line = f"{key}={value}"

    if path.exists():
        content = path.read_text()
        if pattern.search(content):
            path.write_text(pattern.sub(line, content, count=1))
            return
        if not content.endswith("\n"):
            content += "\n"
        path.write_text(content + line + "\n")
    else:
        path.write_text(line + "\n")


class ElasticsearchService:
    def __init__(self, settings):
        self.settings = settings 
        self.client: AsyncElasticsearch | None = None

    def _build_client(
        self,
        api_key: str | None = None,
        basic_auth: tuple[str, str] | None = None,
    ) -> AsyncElasticsearch:
        # Explicit basic_auth wins; otherwise api_key if provided;
        # otherwise fall back to the settings' own credentials.
        auth_kwargs: dict[str, Any]
        if basic_auth is not None:
            auth_kwargs = {"basic_auth": basic_auth}
        elif api_key:
            auth_kwargs = {"api_key": api_key}
        elif self.settings.elasticsearch_api_key:
            auth_kwargs = {"api_key": self.settings.elasticsearch_api_key}
        else:
            auth_kwargs = {"basic_auth": (self.settings.elasticsearch_username, self.settings.elasticsearch_password)}

        # An empty string may come from .env as if it were provided; normalize it to None.
        ca_certs = self.settings.elasticsearch_ca_certs or None

        return AsyncElasticsearch(
            hosts=[self.settings.elasticsearch_host],
            ca_certs=ca_certs,
            verify_certs=ca_certs is not None,
            **auth_kwargs,
        )

    async def connect(self) -> None:
        self.client = self._build_client()

        try:
            info = await self.client.info()
            structlog.get_logger().info("Elasticsearch connected", version=info["version"]["number"])
        except Exception as e:
            structlog.get_logger().error("Elasticsearch connection failed", error=str(e))
            raise

    async def close(self) -> None:
        if self.client:
            await self.client.close()
            structlog.get_logger().info("Elasticsearch connection closed")
            self.client = None

    async def health_check(self) -> dict:
        if not self.client:
            return {"status": "disconnected"}
        
        try:
            health = await self.client.cluster.health()
            return {
                "status": health["status"],
                "number_of_nodes": health["number_of_nodes"],
                "active_shards": health["active_shards"]
            }
        except Exception as e:  # noqa: BLE001
            return {"status": "error", "error": str(e)}

    async def _is_case_key_active(self, encoded: str) -> bool:
        """Checks server-side that an encoded API key is still valid.

        The .env value only proves existence, not validity — a key can be
        invalidated or wiped from the cluster while the file still holds it.
        authenticate() with the key itself is the cheapest live check."""
        probe = self._build_client(api_key=encoded)
        try:
            await probe.security.authenticate()
            return True
        except Exception:  # noqa: BLE001 — any auth failure means "not usable"
            return False
        finally:
            await probe.close()

    def _bootstrap_client(self) -> AsyncElasticsearch | None:
        """Client for stale-key cleanup + creation.

        Privileged key creation is impossible over an API-key session (ES
        rejects derived keys carrying role descriptors), so when the main
        session runs on an API key we bootstrap via user credentials instead.
        Returns None when no usable credential combination exists."""
        if self.settings.elasticsearch_api_key:
            username = self.settings.elasticsearch_username
            password = self.settings.elasticsearch_password
            if username and password:
                return self._build_client(basic_auth=(username, password))
            return None
        return self.client

    async def ensure_case_api_key(self) -> str:
        """Case işlemleri için ayrı bir API key'in var olmasını ve GEÇERLİ
        olmasını garanti eder.

        ELASTICSEARCH_CASE_API_KEY tanımlıysa önce cluster'da geçerliliği
        doğrulanır; geçerliyse dokunulmadan döner, geçersizse temizlenip
        yenisi üretilir. Üretim, ana oturum API key ile açılmışsa kullanıcı
        kimliğiyle ayrı bir bootstrap client üzerinden yapılır (derived key
        kısıtı); kullanıcı bilgisi yoksa açık hata verir. Rol tanımı SADECE
        case index'lerine okuma/yazma verir. Üretilen encoded değer .env'e
        yazılır ve runtime settings güncellenir. connect()'ten sonra
        çağrılmalıdır."""
        existing: str | None = self.settings.elasticsearch_case_api_key
        log = structlog.get_logger()

        if existing and await self._is_case_key_active(existing):
            return existing

        if existing:
            log.warning(
                "case_api_key_env_value_inactive",
                detail="stored ELASTICSEARCH_CASE_API_KEY is not valid on cluster; recreating",
            )

        assert self.client is not None
        bootstrap = self._bootstrap_client()
        if bootstrap is None:
            raise RuntimeError(
                "Cannot create case API key over an API-key session (derived keys "
                "cannot carry role descriptors). Set ELASTICSEARCH_USERNAME / "
                "ELASTICSEARCH_PASSWORD to allow bootstrap."
            )

        try:
            # Aynı isimli süresi geçmemiş eski key'leri temizle (yetim birikmesin).
            try:
                listing = await bootstrap.security.get_api_key(
                    name=CASE_API_KEY_NAME,
                    active_only=True,
                )
                stale_ids = [k["id"] for k in listing.get("api_keys", [])]
                if stale_ids:
                    await bootstrap.security.invalidate_api_key(ids=stale_ids)
                    log.info("case_api_key_stale_invalidated", count=len(stale_ids))
            except Exception as e:  # noqa: BLE001 — temizlik best-effort, üretimi engellememeli
                log.warning("case_api_key_cleanup_failed", error=str(e))

            response = await bootstrap.security.create_api_key(
                name=CASE_API_KEY_NAME,
                role_descriptors={
                    CASE_API_KEY_NAME: {
                        "cluster": [],
                        "indices": [
                            {
                                "names": [".kibana_alerting_cases_*", ".cases-attachments"],
                                "privileges": ["read", "write", "create_index"],
                            }
                        ],
                    }
                },
            )
        finally:
            if bootstrap is not self.client:
                await bootstrap.close()

        encoded: str = response["encoded"]

        _persist_env_var(".env", CASE_API_KEY_ENV_VAR, encoded)
        self.settings.elasticsearch_case_api_key = encoded

        log.info("case_api_key_created", name=CASE_API_KEY_NAME)
        return encoded

    # search_alerts() ve get_alert_by_id(): src/core/interfaces/alert_provider.py
    # içindeki ElasticsearchAlertProvider'da implemente edildi.

    async def _resolve_concrete_index(self, alert_id: str) -> str | None:
        """get()/update() gibi tekli-doküman API'leri wildcard index kabul etmediği
        için, bir alert'in GERÇEKTE hangi concrete index'te olduğunu search+ids
        query ile bulur. Bulunamazsa None döner."""
        assert self.client is not None
        try:
            response = await self.client.search(
                index=ALERTS_INDEX,
                query={"ids": {"values": [alert_id]}},
                size=1,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("resolve_concrete_index_failed", alert_id=alert_id, error=str(e))
            return None
        hits = response["hits"]["hits"]
        if not hits:
            return None
        return hits[0]["_index"]

    async def get_alert_fields(self, alert_id: str) -> dict[str, Any] | None:
        """Bir alert'in ham ES _source verisini döndürür (mapping schemas.py tarafında yapılır)."""
        assert self.client is not None
        try:
            response = await self.client.search(
                index=ALERTS_INDEX,
                query={"ids": {"values": [alert_id]}},
                size=1,
            )
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("get_alert_fields_failed", alert_id=alert_id, error=str(e))
            return None

        hits = response.get("hits", {}).get("hits", [])
        if not hits:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return None

        hit = hits[0]
        source: dict[str, Any] = hit.get("_source", {})

        # _id bilgisini koruyoruz (schema isterse kullanır)
        source.setdefault("_id", hit.get("_id"))

        return source

    VALID_STATUSES: ClassVar[set[str]] = {"new", "in_progress", "resolved", "false_positive"}

    async def update_alert_status(
        self,
        alert_id: str,
        new_status: str,
        comment: str | None = None,
    ) -> bool:
        """Alert'in durumunu (new/in_progress/resolved/false_positive) günceller."""
        assert self.client is not None

        if new_status not in self.VALID_STATUSES:
            structlog.get_logger().error(
                "invalid_alert_status",
                new_status=new_status,
                allowed=sorted(self.VALID_STATUSES),
            )
            return False

        concrete_index = await self._resolve_concrete_index(alert_id)
        if concrete_index is None:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False

        doc: dict[str, Any] = {
            "kibana.alert.workflow_status": new_status,
            "kibana.alert.workflow_status_update_timestamp": datetime.now(UTC).isoformat(),
        }
        if comment:
            doc["kibana.alert.comment"] = comment

        try:
            await self.client.update(
                index=concrete_index,
                id=alert_id,
                doc=doc,
                refresh="wait_for",
            )
        except NotFoundError:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("update_alert_status_failed", alert_id=alert_id, error=str(e))
            return False

        structlog.get_logger().info("alert_status_updated", alert_id=alert_id, new_status=new_status)
        return True

    async def add_alert_tags(self, alert_id: str, tags: list[str]) -> bool:
        """Alert'e, duplicate kontrolü yaparak yeni tag(ler) ekler."""
        assert self.client is not None

        if not tags:
            structlog.get_logger().info("add_alert_tags_noop", alert_id=alert_id, reason="empty_tags")
            return True

        concrete_index = await self._resolve_concrete_index(alert_id)
        if concrete_index is None:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False

        script = {
            "source": (
                "if (ctx._source.kibana == null) { ctx._source.kibana = [:]; } "
                "if (ctx._source.kibana.alert == null) { ctx._source.kibana.alert = [:]; } "
                "if (ctx._source.kibana.alert.workflow_tags == null) { ctx._source.kibana.alert.workflow_tags = []; } "
                "for (tag in params.tags) { "
                "  if (!ctx._source.kibana.alert.workflow_tags.contains(tag)) { "
                "    ctx._source.kibana.alert.workflow_tags.add(tag); "
                "  } "
                "} "
            ),
            "lang": "painless",
            "params": {"tags": tags},
        }

        try:
            await self.client.update(
                index=concrete_index,
                id=alert_id,
                script=script,
                refresh="wait_for",
            )
        except NotFoundError:
            structlog.get_logger().warning("alert_not_found", alert_id=alert_id)
            return False
        except Exception as e:  # noqa: BLE001
            structlog.get_logger().error("add_alert_tags_failed", alert_id=alert_id, error=str(e))
            return False

        structlog.get_logger().info("alert_tags_added", alert_id=alert_id, tags=tags)
        return True

    