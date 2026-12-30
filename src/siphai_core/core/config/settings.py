from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# pydantic_settings.BaseSettings: .env dosyasındaki değişkenleri okuyup python class'a çevirir.
# functools.lru_cache : İlk çağrıda .env okunur, sonraki çağrılarda cache'den döner.


# Settings class (BaseSettings'ten kalıtım alır)
# Her .env değişkeni için bir field tanımlanır.
# Field'lar default değerler ve validation içerir. -> .env okunamazsa değerlerin yerine geçerler.
class Settings(BaseSettings):
    # Pydantic v2 standardı (Config class yerine)
    # extra="ignore": kullanıcının .env'inde kalmış eski/tanınmayan anahtarlar
    # uygulamayı kırmaz (default extra_forbidden'dır).
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "ai-soc-triage"
    debug: bool = False
    log_level: str = "INFO"
    # structlog renderer: "json" | "console" | None (None -> based on debug; see SiphAI-SOC/docs design/software/logging.md)
    log_format: str | None = None
    # structlog output stream: "stderr" | "stdout" (default stderr so MCP stdio transport is never polluted)
    log_stream: str = "stderr"
    elasticsearch_host: str = "http://localhost:9200"
    elasticsearch_username: str = "elastic"
    elasticsearch_password: str = "changeme"
    elasticsearch_ca_certs: str | None = None
    # Verilirse basic_auth yerine API key ile bağlanılır
    elasticsearch_api_key: str | None = None
    # Case write işlemleri için ayrı (yüksek yetkili) API key
    elasticsearch_case_api_key: str | None = None
    # Case write işlemleri için named user (restricted index yazımı) — basic auth
    elasticsearch_case_username: str | None = None
    elasticsearch_case_password: str | None = None
    # Case oluşturulurken created_by.profile_uid olarak yazılan kullanıcı profil UID'si
    elasticsearch_profile_uid: str | None = None
    # Optional override for the Kibana cases index (auto-discovers .kibana_alerting_cases* when unset)
    elasticsearch_case_index: str | None = None

    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    slack_webhook_url: str = ""
    virustotal_api_key: str = ""
    abuseipdb_api_key: str = ""
    greynoise_api_key: str = ""
    otx_api_key: str = ""
    hibp_api_key: str = ""
    nvd_api_key: str = ""
    wazuh_api_url: str = ""
    wazuh_api_username: str = ""
    wazuh_api_password: str = ""
    wazuh_verify_ssl: bool = False
    openai_api_key: str = ""
    openai_model: str = "gpt-4o"

    redis_url: str = "redis://localhost:6379"
    redis_cache_ttl: int = 86400

    # Verdict skorlaması: her kaynağın 0-100 normalize alt skorunun ağırlıklı ortalaması.
    # Başlangıçta eşit (1.0); ileride gerçek veriyle kalibre edilecek (docs/ENRICHMENT_PIPELINE.md).
    # Negatif ağırlık anlamsız ve skorlamayı bozar — ge=0 ile engellenir.
    verdict_weight_virustotal: float = Field(default=1.0, ge=0)
    verdict_weight_abuseipdb: float = Field(default=1.0, ge=0)
    verdict_weight_greynoise: float = Field(default=1.0, ge=0)

    # Aggregation (alert gruplama)
    aggregation_enabled: bool = True
    aggregation_dedup_window_seconds: int = 300  # 5 dk
    aggregation_time_window_seconds: int = 900  # 15 dk
    aggregation_correlation_window_seconds: int = 3600  # 1 saat
    aggregation_max_alerts_per_group: int = 100
    aggregation_poll_interval_seconds: int = 30


# get_settings() fonksiyonu (@lru_cache decorator ile)
@lru_cache
def get_settings() -> Settings:
    return Settings()