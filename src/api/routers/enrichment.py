# TODO: fastapi.APIRouter import et
# TODO: pydantic.BaseModel import et
# TODO: enum.Enum import et


router = APIRouter()


# TODO: IOCType enum (ip, hash, domain, url)
# TODO: EnrichmentRequest modeli (ioc_type, ioc_value)
# TODO: BatchEnrichmentRequest modeli (iocs: list[EnrichmentRequest])


@router.post("/")
async def enrich_ioc(body: EnrichmentRequest):
    # TODO: Phase 2 - enrichment_service'i al
    # TODO: IOC tipine göre enrich fonksiyonunu çağır
    # TODO: Sonucu döndür
    pass


@router.post("/batch")
async def batch_enrich(body: BatchEnrichmentRequest):
    # TODO: Phase 2 - enrichment_service'i al
    # TODO: batch_enrich() çağır
    # TODO: {"results": [...], "total": ...} döndür
    pass
