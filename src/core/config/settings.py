from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    # Application
    app_name: str = "ai-soc-triage"
    debug: bool = False
    log_level: str = "INFO"

    # Elasticsearch
    elasticsearch_host: str = "http://localhost:9200"
    elasticsearch_username: str = "elastic"
    elasticsearch_password: str = "changeme"
    elasticsearch_ca_certs: str | None = None

    # Wazuh
    wazuh_api_url: str = "https://localhost:55000"
    wazuh_api_username: str = "wazuh"
    wazuh_api_password: str = "changeme"
    wazuh_api_verify_ssl: bool = False

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    redis_cache_ttl: int = 86400  # 24 hours

    # External APIs
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    greynoise_api_key: str = ""

    # OpenAI
    openai_api_key: str = ""
    openai_model: str = "gpt-4o"

    # Slack
    slack_bot_token: str = ""
    slack_signing_secret: str = ""
    slack_alert_channel: str = ""

    # Telegram
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""

    # MCP
    mcp_transport: str = "stdio"

    # FastAPI
    rest_api_host: str = "0.0.0.0"
    rest_api_port: int = 8001
    mcp_server_port: int = 8000

    # Security
    jwt_secret_key: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    webhook_secret: str = ""

    # Rate Limiting
    rate_limit_requests: int = 100
    rate_limit_window: int = 60

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


@lru_cache
def get_settings() -> Settings:
    return Settings()
