from pydantic_settings import BaseSettings
#from pydantic import Field
from functools import lru_cache
# pydantic_settings.BaseSettings: .env dosyasındaki değişkenleri okuyup python class'a çevirir.
# pydantic.Field : şimdilik yok,
# ileride validation (Field(gt=0)), alias (Field(alias="ES_HOST")) veya description eklemek istersek geri ekleyebiliriz. 
# Şimdilik default değerler yeterli. 
# functools.lru_cache : İlk çağrıda .env okunur, sonraki çağrılarda cache'den döner. 

# Settings class (BaseSettings'ten kalıtım alır)
# Her .env değişkeni için bir field tanımlanır. 
# Field'lar default değerler ve validation içerir. -> .env okunamazsa değerlerin yerine geçerler.
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")

    app_name: str = "ai-soc-triage"
    debug: bool = False
    log_level: str = "INFO"
    elasticsearch_host: str = "http://localhost:9200"
    elasticsearch_username: str = "elastic"
    elasticsearch_password: str = "changeme"
    elasticsearch_ca_certs: str | None = None

    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    greynoise_api_key: str = ""
    openai_api_key: str = ""
    openai_model: str = "gpt-4o"
    mcp_transport: str = "stdio"

    redis_url: str = "redis://localhost:6379"
    redis_cache_ttl: int = 86400

    rest_api_host : str = "0.0.0.0"
    rest_api_port : int = 8001
    mcp_server_port : int = 8000

    jwt_secret_key: str = "your-secret-key"
    jwt_algorithm: str = "HS256"
    webhook_secret: str = ""

    rate_limit_requests: int = 100
    rate_limit_window: int = 60


# Config classı ile env_file=".env" belirtilir. Dosya otomatik okunur.
#class Config:
#    env_file = ".env"
#    env_file_encoding = "utf-8"
# NOT: bunun yerine "model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8")" iş görür
# bu class pydantic_v1 özelliği, projede pydantic_v2 kullanıldığı için bu tercih edildi. (Daha modern ve temiz.)

# get_settings() fonksiyonu (@lru_cache decorator ile)
@lru_cache
def get_settings() -> Settings:
    return Settings()