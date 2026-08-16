from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from enum import Enum

router = APIRouter()


class IOCType(str, Enum):
    IP = "ip"
    HASH = "hash"
    DOMAIN = "domain"
    URL = "url"


class EnrichmentRequest(BaseModel):
    ioc_type: IOCType
    ioc_value: str


class BatchEnrichmentRequest(BaseModel):
    iocs: list[EnrichmentRequest]


def get_enrichment_service():
    from src.api.main import app
    return app.state.enrichment_service


@router.post("/")
async def enrich_ioc(body: EnrichmentRequest):
    service = get_enrichment_service()

    if body.ioc_type == IOCType.IP:
        result = await service.enrich_ip(body.ioc_value)
    elif body.ioc_type == IOCType.DOMAIN:
        result = await service.enrich_domain(body.ioc_value)
    elif body.ioc_type == IOCType.HASH:
        result = await service.enrich_hash(body.ioc_value)
    elif body.ioc_type == IOCType.URL:
        result = await service.enrich_url(body.ioc_value)
    else:
        raise HTTPException(status_code=400, detail="Invalid IOC type")

    return result


@router.post("/batch")
async def batch_enrich(body: BatchEnrichmentRequest):
    service = get_enrichment_service()

    iocs = [{"ioc_type": i.ioc_type.value, "ioc_value": i.ioc_value} for i in body.iocs]
    results = await service.batch_enrich(iocs)

    return {
        "results": results,
        "total": len(results),
    }
