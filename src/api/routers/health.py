from fastapi import APIRouter
from datetime import datetime

router = APIRouter()


@router.get("/")
async def health_check():
    # TODO: Phase 1 - Add actual health checks
    # - Elasticsearch health
    # - Redis health (Phase 2)
    # - External API connectivity (Phase 2)
    return {
        "status": "ok",
        "service": "ai-soc-triage",
        "timestamp": datetime.utcnow().isoformat(),
        "services": {
            "elasticsearch": "pending",
            "redis": "pending",
        },
    }
