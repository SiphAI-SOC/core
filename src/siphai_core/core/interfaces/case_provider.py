"""Case Provider: Case CRUD operations on Elasticsearch."""

import hashlib
from abc import ABC, abstractmethod
from datetime import UTC, datetime
from typing import Any, ClassVar
from uuid import uuid4

import structlog
from elasticsearch import AsyncElasticsearch, ConflictError
from elasticsearch.exceptions import NotFoundError

from siphai_core.core.models.schemas import ES_TO_CASE_STATUS
from siphai_core.integrations.elasticsearch.service import ElasticsearchService

# Index where Kibana cases are written
# Warning: This is a system index; direct access may be restricted in the future.
CASE_INDEX = ".kibana_alerting_cases_9.5.0_001"


class CaseProvider(ABC):
    """Contract for querying/creating/updating cases."""

    @abstractmethod
    async def create_case(
        self,
        title: str,
        description: str,
        severity: int,
        alert_ids: list[str] | None = None,
        author: str | None = None,
    ) -> dict[str, Any]:
        """Creates a new case and returns the case_id."""
        ...

    @abstractmethod
    async def get_case(self, case_id: str) -> dict[str, Any] | None:
        """Fetches a single case by ID and returns None if it does not exist."""
        ...

    @abstractmethod
    async def update_case_status(self, case_id: str, status: int) -> bool:
        """Updates the case status (0=open, 10=in-progress, 20=closed)."""
        ...

    @abstractmethod
    async def add_comment(self, case_id: str, comment: str, author: str) -> bool:
        """Adds a comment to the case."""
        ...

    @abstractmethod
    async def list_cases(
        self,
        status: int | None = None,
        severity: int | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        """Returns a list of cases (filtering + pagination)."""
        ...

    @abstractmethod
    async def link_alerts_to_case(self, case_id: str, alert_ids: list[str]) -> bool:
        """Appends alert references to an existing case (deduped by alert id)."""
        ...

    @abstractmethod
    async def update_case(
        self,
        case_id: str,
        status: int | None = None,
        tags: list[str] | None = None,
        verdict: str | None = None,
    ) -> bool:
        """Partially updates mutable case fields under OCC protection."""
        ...

    @abstractmethod
    async def list_comments(
        self,
        case_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> list[dict[str, Any]]:
        """Lists comment attachments for a case ordered chronologically."""
        ...


class ElasticsearchCaseProvider(CaseProvider):
    """Elasticsearch implementation."""

    # OCC yeniden deneme üst sınırı: kalıcı çakışmada sonsuz döngüye girme.
    MAX_COUNTER_ATTEMPTS: ClassVar[int] = 5

    def __init__(self, es_service: ElasticsearchService):
        self.es = es_service
        self._case_index: str | None = None

    async def _resolve_case_index(self) -> str:
        """Resolve cases index from settings, cluster discovery, or default fallback."""
        if self._case_index is not None:
            return self._case_index

        configured = getattr(self.es.settings, "elasticsearch_case_index", None)
        if isinstance(configured, str) and configured.strip():
            self._case_index = configured.strip()
            return self._case_index

        pattern = ".kibana_alerting_cases*"
        for getter in (self.client.indices.get_alias, self.client.indices.get):
            try:
                result = await getter(index=pattern)
                body = result.body if hasattr(result, "body") else result
                if isinstance(body, dict) and body:
                    resolved = max(str(name) for name in body)
                    self._case_index = resolved
                    return self._case_index
            except Exception as exc:  # noqa: BLE001
                structlog.get_logger().debug(
                    "case_index_discovery_attempt_failed",
                    pattern=pattern,
                    error=str(exc),
                )

        self._case_index = CASE_INDEX
        return self._case_index

    @property
    def client(self) -> AsyncElasticsearch:
        """Case işlemleri için client (restricted index yazımı).
        
        es.case_client, ELASTICSEARCH_CASE_USERNAME/PASSWORD ile
        ayrı bir basic-auth client döndürür; tanımlı değilse ana client'a döner."""
        return self.es.case_client

    async def close(self) -> None:
        # Named user yaklaşımında ayrı client kapattığımız bir şey yok
        # (her çağrıda yeniden oluşturulmaz, cached'dir).
        pass

    async def create_case(
        self,
        title: str,
        description: str,
        severity: int,
        alert_ids: list[str] | None = None,
        author: str | None = None,  # required; raises ValueError if missing/empty
    ) -> dict[str, Any]:
        if not author:
            raise ValueError("create_case requires an explicit 'author' — silent attribution is not allowed")

        now = datetime.now(UTC).isoformat()

        # references: alert connections (if any)
        references = []
        if alert_ids:
            references = [{"id": aid, "type": "alert", "name": ""} for aid in alert_ids]

        created_by: dict[str, str] = {"username": author}
        if self.es.settings.elasticsearch_profile_uid:
            created_by["profile_uid"] = self.es.settings.elasticsearch_profile_uid

        document = {
            "type": "cases",
            "namespaces": ["default"],
            "coreMigrationVersion": "8.8.0",
            "typeMigrationVersion": "10.10.0",
            "managed": False,
            "references": references,
            "cases": {
                "title": title,
                "description": description,
                "severity": severity,
                "status": 0,  # open
                "owner": "securitySolution",
                "created_by": created_by,
                "created_at": now,
                "settings": {
                    "syncAlerts": True,
                    "extractObservables": False
                }
            }
        }

        # Kibana convention: case document IDs use the cases:{uuid} format.
        case_id = f"cases:{uuid4()}"
        case_index = await self._resolve_case_index()
        result = await self.client.index(
            index=case_index,
            document=document,
            id=case_id,
            refresh="wait_for",
        )
        return {"id": result["_id"], **document}


    async def get_case(self, case_id: str) -> dict[str, Any] | None:
        case_index = await self._resolve_case_index()
        try:
            response = await self.client.get(index=case_index, id=case_id)
            return {"id": response["_id"], **response["_source"]}
        except NotFoundError:
            return None

    async def update_case_status(self, case_id: str, status: int) -> bool:
        return await self.update_case(case_id, status=status)

    async def add_comment(self, case_id: str, comment: str, author: str) -> bool:
        if not author:
            raise ValueError("add_comment requires an explicit 'author' — silent attribution is not allowed")
        now = datetime.now(UTC).isoformat()
        # Deterministic attachment id: a retry of the same logical comment
        # (same case + comment + author) writes the SAME _id, so ES overwrites
        # instead of creating a duplicate when the caller retries a
        # partially-succeeded add_comment.
        attachment_id = hashlib.sha256(f"{case_id}|{comment}|{author}".encode()).hexdigest()[:32]

        document = {
            "case": {"id": case_id},
            "attachment": {
                "attachment_id": attachment_id,
                "comment": comment,
                "type": "comment"
            },
            "created_at": now,
            "created_by": {"username": author},
            "owner": "securitySolution",
            "space_id": "default"
        }
        await self.client.index(index=".cases-attachments", document=document, refresh="wait_for")

        # Increment the case.total_comments counter in Python (proje kuralı:
        # Painless yasak). Optimistic concurrency: sürüm korumalı kısmi güncelleme;
        # okuma ile yazma arasına eşzamanlı bir yazım girerse (409) taze sürümle
        # yeniden denenir.
        case_index = await self._resolve_case_index()
        for _attempt in range(self.MAX_COUNTER_ATTEMPTS):
            current = await self.client.get(index=case_index, id=case_id)
            total = ((current["_source"].get("cases") or {}).get("total_comments")) or 0
            try:
                await self.client.update(
                    index=case_index,
                    id=case_id,
                    doc={"cases": {"total_comments": total + 1}},
                    if_seq_no=current["_seq_no"],
                    if_primary_term=current["_primary_term"],
                    refresh="wait_for",
                )
                return True
            except ConflictError:
                continue

        # Attachment is already written; the counter could not be incremented.
        # No cross-document transaction exists, so the count is now out of sync.
        # Log it loudly for a future reconciliation job (recount total_comments
        # from .cases-attachments for this case).
        structlog.get_logger().error(
            "add_comment_counter_desync",
            case_id=case_id,
            attachment_id=attachment_id,
            attempts=self.MAX_COUNTER_ATTEMPTS,
        )
        raise RuntimeError(
            f"add_comment: total_comments could not be updated after "
            f"{self.MAX_COUNTER_ATTEMPTS} attempts (persistent concurrent modification)"
        )

    async def list_cases(
        self,
        status: int | None = None,
        severity: int | None = None,
        page: int = 1,
        page_size: int = 20,
    ) -> dict[str, Any]:
        filters: list[dict[str, Any]] = [
            {"term": {"type": "cases"}}  # get only cases (no alert/comments)
        ]
        if status is not None:
            filters.append({"term": {"cases.status": status}})
        if severity is not None:
            filters.append({"term": {"cases.severity": severity}})

        query = {"bool": {"filter": filters}} if filters else {"match_all": {}}

        case_index = await self._resolve_case_index()
        response = await self.client.search(
            index=case_index,
            query=query,
            sort=[{"cases.created_at": {"order": "desc"}}],
            from_=(page - 1) * page_size,
            size=page_size,
        )

        cases = [{"_id": hit["_id"], **hit["_source"]} for hit in response["hits"]["hits"]]
        total = response["hits"]["total"]["value"]

        return {"cases": cases, "total": total, "page": page, "page_size": page_size}

    async def link_alerts_to_case(self, case_id: str, alert_ids: list[str]) -> bool:
        if not alert_ids:
            return True

        case_index = await self._resolve_case_index()
        for _attempt in range(self.MAX_COUNTER_ATTEMPTS):
            try:
                response = await self.client.get(index=case_index, id=case_id)
            except NotFoundError:
                return False

            existing_refs: list[dict[str, Any]] = list(response["_source"].get("references") or [])
            existing_alert_ids = {
                str(ref.get("id")) for ref in existing_refs if ref.get("type") == "alert"
            }

            new_refs: list[dict[str, Any]] = []
            for alert_id in alert_ids:
                if alert_id not in existing_alert_ids:
                    existing_alert_ids.add(alert_id)
                    new_refs.append({"id": alert_id, "type": "alert", "name": ""})

            if not new_refs:
                return True

            try:
                await self.client.update(
                    index=case_index,
                    id=case_id,
                    doc={"references": existing_refs + new_refs},
                    if_seq_no=response["_seq_no"],
                    if_primary_term=response["_primary_term"],
                    refresh="wait_for",
                )
                return True
            except ConflictError:
                continue

        raise RuntimeError(
            f"link_alerts_to_case: could not update after {self.MAX_COUNTER_ATTEMPTS} "
            f"attempts (persistent concurrent modification)"
        )

    async def update_case(
        self,
        case_id: str,
        status: int | None = None,
        tags: list[str] | None = None,
        verdict: str | None = None,
    ) -> bool:
        if status is not None and status not in ES_TO_CASE_STATUS:
            raise ValueError(
                f"invalid case status: {status!r} (expected one of {sorted(ES_TO_CASE_STATUS)})"
            )
        if status is None and tags is None and verdict is None:
            return True

        case_index = await self._resolve_case_index()
        for _attempt in range(self.MAX_COUNTER_ATTEMPTS):
            try:
                response = await self.client.get(index=case_index, id=case_id)
            except NotFoundError:
                return False

            case = response["_source"]
            now_iso = datetime.now(UTC).isoformat()
            cases_update: dict[str, Any] = {"updated_at": now_iso}
            if status is not None:
                cases_update["status"] = status
                # write-once: stamp in_progress_at only on the first transition
                if status == 10 and not ((case.get("cases") or {}).get("in_progress_at")):
                    cases_update["in_progress_at"] = now_iso
            if tags is not None:
                cases_update["tags"] = tags
            if verdict is not None:
                cases_update["verdict"] = verdict

            try:
                await self.client.update(
                    index=case_index,
                    id=case_id,
                    doc={"cases": cases_update},
                    if_seq_no=response["_seq_no"],
                    if_primary_term=response["_primary_term"],
                    refresh="wait_for",
                )
                return True
            except ConflictError:
                continue

        raise RuntimeError(
            f"update_case: could not update after {self.MAX_COUNTER_ATTEMPTS} "
            f"attempts (persistent concurrent modification)"
        )

    async def list_comments(
        self,
        case_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> list[dict[str, Any]]:
        response = await self.client.search(
            index=".cases-attachments",
            query={
                "bool": {
                    "filter": [
                        {"term": {"case.id": case_id}},
                        {"term": {"attachment.type": "comment"}},
                    ]
                }
            },
            sort=[{"created_at": {"order": "asc"}}],
            from_=(page - 1) * page_size,
            size=page_size,
        )
        return [{"_id": hit["_id"], **hit["_source"]} for hit in response["hits"]["hits"]]


