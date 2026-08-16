from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import structlog

from src.core.config.settings import get_settings
from src.integrations.elasticsearch.service import ElasticsearchService
from src.integrations.external.enrichment import EnrichmentService

logger = structlog.get_logger()


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    app.state.settings = settings

    es_service = ElasticsearchService(settings)
    await es_service.connect()
    app.state.es_service = es_service

    enrichment_service = EnrichmentService(settings)
    await enrichment_service.connect()
    app.state.enrichment_service = enrichment_service

    logger.info("AI-SOC Triage started")

    yield

    await es_service.close()
    await enrichment_service.close()
    logger.info("AI-SOC Triage stopped")


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.app_name,
        description="AI-Managed SOC Triage Alert System",
        version="0.1.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    from src.api.routers import alerts, cases, enrichment, health

    app.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
    app.include_router(cases.router, prefix="/cases", tags=["cases"])
    app.include_router(enrichment.router, prefix="/enrichment", tags=["enrichment"])
    app.include_router(health.router, prefix="/health", tags=["health"])

    return app


app = create_app()
