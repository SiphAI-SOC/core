from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from src.integrations.elasticsearch.service import ElasticsearchService

router = APIRouter()


class CaseCreateRequest(BaseModel):
    title: str
    description: str
    severity: str
    alert_ids: list[str]
    status: str = "open"


class CaseNoteRequest(BaseModel):
    author: str
    content: str


class AddAlertsToCaseRequest(BaseModel):
    alert_ids: list[str]


def get_es_service() -> ElasticsearchService:
    from src.api.main import app
    return app.state.es_service


@router.post("/")
async def create_case(body: CaseCreateRequest):
    es = get_es_service()
    case_id = await es.create_case(
        title=body.title,
        description=body.description,
        severity=body.severity,
        alert_ids=body.alert_ids,
        status=body.status,
    )
    if not case_id:
        raise HTTPException(status_code=500, detail="Failed to create case")
    return {"status": "ok", "case_id": case_id}


@router.get("/{case_id}")
async def get_case(case_id: str):
    es = get_es_service()
    case = await es.get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case


@router.post("/{case_id}/notes")
async def add_case_note(case_id: str, body: CaseNoteRequest):
    es = get_es_service()
    success = await es.add_case_note(
        case_id=case_id,
        author=body.author,
        content=body.content,
    )
    if not success:
        raise HTTPException(status_code=500, detail="Failed to add note")
    return {"status": "ok", "case_id": case_id}


@router.post("/{case_id}/alerts")
async def add_alerts_to_case(case_id: str, body: AddAlertsToCaseRequest):
    es = get_es_service()
    success = await es.add_alerts_to_case(
        alert_ids=body.alert_ids,
        case_id=case_id,
    )
    if not success:
        raise HTTPException(status_code=500, detail="Failed to add alerts to case")
    return {"status": "ok", "case_id": case_id, "alert_count": len(body.alert_ids)}
