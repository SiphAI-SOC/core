# TODO: fastapi.APIRouter, HTTPException import et
# TODO: pydantic.BaseModel import et


router = APIRouter()


# TODO: CaseCreateRequest modeli (title, description, severity, alert_ids[], status)
# TODO: CaseNoteRequest modeli (author, content)
# TODO: AddAlertsToCaseRequest modeli (alert_ids[])


def get_es_service():
    # TODO: app.state.es_service'i döndür
    pass


@router.post("/")
async def create_case(body: CaseCreateRequest):
    # TODO: es_service'i al
    # TODO: es_service.create_case() çağır
    # TODO: Başarısızsa HTTPException(500)
    # TODO: {"status": "ok", "case_id": ...} döndür
    pass


@router.get("/{case_id}")
async def get_case(case_id: str):
    # TODO: es_service'i al
    # TODO: es_service.get_case() çağır
    # TODO: Bulunamadıysa HTTPException(404)
    # TODO: Case'i döndür
    pass


@router.post("/{case_id}/notes")
async def add_case_note(case_id: str, body: CaseNoteRequest):
    # TODO: es_service'i al
    # TODO: es_service.add_case_note() çağır
    # TODO: Başarısızsa HTTPException(500)
    # TODO: {"status": "ok", "case_id": ...} döndür
    pass


@router.post("/{case_id}/alerts")
async def add_alerts_to_case(case_id: str, body: AddAlertsToCaseRequest):
    # TODO: es_service'i al
    # TODO: es_service.add_alerts_to_case() çağır
    # TODO: Başarısızsa HTTPException(500)
    # TODO: {"status": "ok", "case_id": ..., "alert_count": ...} döndür
    pass
