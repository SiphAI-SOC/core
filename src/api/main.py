# TODO: contextlib.asynccontextmanager import et
# TODO: fastapi.FastAPI, CORSMiddleware import et
# TODO: structlog import et
# TODO: Settings'i import et
# TODO: ElasticsearchService'i import et


@asynccontextmanager
async def lifespan(app: FastAPI):
    # TODO: Settings'i al, app.state.settings'e kaydet
    # TODO: ElasticsearchService oluştur, connect() çağır
    # TODO: app.state.es_service'e kaydet
    # TODO: Log yaz: "AI-SOC Triage started"
    # TODO: yield
    # TODO: es_service.close() çağır
    # TODO: Log yaz: "AI-SOC Triage stopped"
    pass


def create_app() -> FastAPI:
    # TODO: Settings'i al
    # TODO: FastAPI instance oluştur (title, description, version, lifespan)
    # TODO: CORS middleware ekle
    # TODO: Router'ları include et (alerts, cases, enrichment, health)
    # TODO: app'i döndür
    pass


app = create_app()
