# TODO: fastapi.APIRouter, HTTPException, Query import et
# TODO: pydantic.BaseModel import et
# TODO: ElasticsearchService'i import et


router = APIRouter()


# TODO: AlertStatusUpdate modeli (status, comment)
# TODO: AlertTagsUpdate modeli (tags: list[str])


def get_es_service():
    # TODO: app.state.es_service'i döndür
    pass


@router.get("/")
async def list_alerts(
    kql_query: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    time_range_start: str | None = None,
    time_range_end: str | None = None,
    page: int = 1,
    page_size: int = 50,
):
    # TODO: es_service'i al
    # TODO: es_service.search_alerts() çağır
    # TODO: Sonucu döndür
    pass


@router.get("/{alert_id}")
async def get_alert(alert_id: str, include_enrichment: bool = False):
    # TODO: es_service'i al
    # TODO: es_service.get_alert_by_id() çağır
    # TODO: Bulunamadıysa HTTPException(404)
    # TODO: include_enrichment=True ise enrichment_service'i çağır, source_ip ve dest_ip'yi enrich et
    # TODO: Alert'i döndür
    pass


@router.get("/{alert_id}/fields")
async def get_alert_fields(alert_id: str, include_enrichment: bool = False):
    # TODO: es_service'i al
    # TODO: es_service.get_alert_fields() çağır
    # TODO: Bulunamadıysa HTTPException(404)
    # TODO: include_enrichment=True ise enrichment ekle
    # TODO: Field'ları döndür
    pass


@router.patch("/{alert_id}/status")
async def update_alert_status(alert_id: str, body: AlertStatusUpdate):
    # TODO: es_service'i al
    # TODO: es_service.update_alert_status() çağır
    # TODO: Başarısızsa HTTPException(500)
    # TODO: {"status": "ok", "alert_id": ..., "new_status": ...} döndür
    pass


@router.post("/{alert_id}/tags")
async def add_alert_tags(alert_id: str, body: AlertTagsUpdate):
    # TODO: es_service'i al
    # TODO: es_service.add_alert_tags() çağır
    # TODO: Başarısızsa HTTPException(500)
    # TODO: {"status": "ok", "alert_id": ..., "tags": ...} döndür
    pass
