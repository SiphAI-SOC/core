from src.core.config.settings import Settings


def test_settings_reads_utf8_env_values(tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        'APP_NAME="AI-SOC Triage - İstanbul"\n'
        'DEBUG=true\n'
        'LOG_LEVEL=INFO\n'
        'ELASTICSEARCH_HOST="localhost"\n'
        'ELASTICSEARCH_PORT=9200\n',
        encoding="utf-8",
    )

    settings = Settings(_env_file=env_file)

    assert settings.app_name == "AI-SOC Triage - İstanbul"
    assert settings.debug is True
    assert settings.elasticsearch_host == "localhost"
    assert settings.elasticsearch_port == 9200
