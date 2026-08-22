"""Case Provider: Case CRUD operations on Elasticsearch."""

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from elasticsearch import AsyncElasticsearch
from elasticsearch.exceptions import NotFoundError

from src.integrations.elasticsearch.service import ElasticsearchService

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


class ElasticsearchCaseProvider(CaseProvider):
    """Elasticsearch implementation."""

    def __init__(self, es_service: ElasticsearchService):
        self.es = es_service
        # Separate client for case writes (higher-privileged).
        # Uses ELASTICSEARCH_CASE_API_KEY if defined; otherwise falls back to the main client.
        self._client: AsyncElasticsearch | None = None

    @property
    def client(self) -> AsyncElasticsearch:
        if self._client is not None:
            return self._client
        case_api_key = self.es.settings.elasticsearch_case_api_key
        if case_api_key:
            self._client = self.es._build_client(case_api_key)
        else:
            self._client = self.es.client
        return self._client

    async def close(self) -> None:
        if self._client is not None and self._client is not self.es.client:
            await self._client.close()
            self._client = None

    async def create_case(
        self,
        title: str,
        description: str,
        severity: int,
        alert_ids: list[str] | None = None,
        author: str = "",  # required; raises ValueError if left empty
    ) -> dict[str, Any]:
        if not author:
            raise ValueError("create_case requires an explicit 'author' — silent attribution is not allowed")

        now = datetime.now(timezone.utc).isoformat()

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
        result = await self.client.index(
            index=CASE_INDEX,
            document=document,
            id=case_id,
            refresh="wait_for",
        )
        return {"id": result["_id"], **document}


    async def get_case(self, case_id: str) -> dict[str, Any] | None:
        try:
            response = await self.client.get(index=CASE_INDEX, id=case_id)
            return {"id": response["_id"], **response["_source"]}
        except NotFoundError:
            return None

    async def update_case_status(self, case_id: str, status: int) -> bool:
        # Fetch the existing case
        try:
            response = await self.client.get(index=CASE_INDEX, id=case_id)
            case = response["_source"]  # assigned to variable.
        except NotFoundError:
            return False
            
        # Update the status
        case["cases"]["status"] = status
        case["cases"]["updated_at"] = datetime.now(timezone.utc).isoformat()

        now_iso = case["cases"]["updated_at"]
        if status == 10 and not case["cases"].get("in_progress_at"):
            case["cases"]["in_progress_at"] = now_iso


        # Update the document in Elasticsearch
        await self.client.update(
            index=CASE_INDEX,
            id=case_id,
            doc=case,
            refresh="wait_for",
        )
        return True

    async def add_comment(self, case_id: str, comment: str, author: str) -> bool:
        now = datetime.now(timezone.utc).isoformat()

        document = {
            "case": {"id": case_id},
            "attachment": {
                "attachment_id": str(uuid4()),
                "comment": comment,
                "type": "comment"
            },
            "created_at": now,
            "created_by": {"username": author},
            "owner": "securitySolution",
            "space_id": "default"
        }
        await self.client.index(index=".cases-attachments", document=document, refresh="wait_for")

        # Increment the case.total_comments counter
        await self.client.update(
            index=CASE_INDEX,
            id=case_id,
            script={"source": "ctx._source.cases.total_comments = (ctx._source.cases.total_comments ?: 0) + 1"},
            refresh="wait_for",
        )
        return True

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

        response = await self.client.search(
            index=CASE_INDEX,
            query=query,
            sort=[{"cases.created_at": {"order": "desc"}}],
            from_=(page - 1) * page_size,
            size=page_size,
        )

        cases = [{"_id": hit["_id"], **hit["_source"]} for hit in response["hits"]["hits"]]
        total = response["hits"]["total"]["value"]

        return {"cases": cases, "total": total, "page": page, "page_size": page_size}


