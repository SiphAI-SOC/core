from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel
from src.integrations.elasticsearch.service import ElasticsearchService

router = APIRouter()


class AlertSearchRequest(BaseModel):
    kql_query: str | None = None
    severity: str | None = None
    status: str | None = None
    time_range_start: str | None = None
    time_range_end: str | None = None
    page: int = 1
    page_size: int = 50


class AlertStatusUpdate(BaseModel):
    status: str
    comment: str | None = None


class AlertTagsUpdate(BaseModel):
    tags: list[str]


def get_es_service() -> ElasticsearchService:
    from src.api.main import app
    return app.state.es_service


def get_enrichment_service():
    from src.api.main import app
    return getattr(app.state, "enrichment_service", None)


@router.get("/")
async def list_alerts(
    kql_query: str | None = Query(None, description="KQL query string"),
    severity: str | None = Query(None, description="Filter by severity"),
    status: str | None = Query(None, description="Filter by status"),
    time_range_start: str | None = Query(None, description="Start time (ISO format)"),
    time_range_end: str | None = Query(None, description="End time (ISO format)"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
):
    es = get_es_service()
    result = await es.search_alerts(
        kql_query=kql_query,
        severity=severity,
        status=status,
        time_range_start=time_range_start,
        time_range_end=time_range_end,
        page=page,
        page_size=page_size,
    )
    return result


@router.get("/{alert_id}")
async def get_alert(alert_id: str, include_enrichment: bool = False):
    es = get_es_service()
    alert = await es.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    if include_enrichment:
        enrichment_service = get_enrichment_service()
        if enrichment_service:
            enrichment = {}
            source_ip = alert.get("source", {}).get("ip")
            dest_ip = alert.get("destination", {}).get("ip")

            if source_ip:
                enrichment["source_ip"] = await enrichment_service.enrich_ip(source_ip)
            if dest_ip:
                enrichment["destination_ip"] = await enrichment_service.enrich_ip(dest_ip)

            alert["enrichment"] = enrichment

    return alert


@router.get("/{alert_id}/fields")
async def get_alert_fields(alert_id: str, include_enrichment: bool = False):
    es = get_es_service()
    fields = await es.get_alert_fields(alert_id)
    if not fields:
        raise HTTPException(status_code=404, detail="Alert not found")

    if include_enrichment:
        enrichment_service = get_enrichment_service()
        if enrichment_service:
            enrichment = {}
            source_ip = fields.get("source.ip")
            dest_ip = fields.get("destination.ip")

            if source_ip:
                enrichment["source_ip"] = await enrichment_service.enrich_ip(source_ip)
            if dest_ip:
                enrichment["destination_ip"] = await enrichment_service.enrich_ip(dest_ip)

            fields["enrichment"] = enrichment

    return fields


@router.patch("/{alert_id}/status")
async def update_alert_status(alert_id: str, body: AlertStatusUpdate):
    es = get_es_service()
    success = await es.update_alert_status(
        alert_id=alert_id,
        new_status=body.status,
        comment=body.comment,
    )
    if not success:
        raise HTTPException(status_code=500, detail="Failed to update alert status")
    return {"status": "ok", "alert_id": alert_id, "new_status": body.status}


@router.post("/{alert_id}/tags")
async def add_alert_tags(alert_id: str, body: AlertTagsUpdate):
    es = get_es_service()
    success = await es.add_alert_tags(alert_id=alert_id, tags=body.tags)
    if not success:
        raise HTTPException(status_code=500, detail="Failed to add tags")
    return {"status": "ok", "alert_id": alert_id, "tags": body.tags}
