# TODO: fastapi.APIRouter import et
# TODO: datetime.datetime import et


router = APIRouter()


@router.get("/")
async def health_check():
    # TODO: es_service'i al
    # TODO: es_service.health_check() çağır
    # TODO: {"status": "ok", "service": "ai-soc-triage", "timestamp": ..., "services": {...}} döndür
    pass
