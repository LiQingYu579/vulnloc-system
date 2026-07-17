from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "vulnloc-backend"
    app_version: str = "1.0.0"
    app_env: str = "development"
    log_level: str = "INFO"
    log_format: str = "text"
    api_prefix: str = "/api"
    database_url: str = "sqlite:///./vulnloc_dev.db"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    storage_root: str = "storage"
    max_upload_size_bytes: int = 50 * 1024 * 1024
    max_extracted_size_bytes: int = 200 * 1024 * 1024
    max_zip_members: int = 5000
    max_source_content_bytes: int = 1024 * 1024
    max_parse_file_size_mb: int = 5
    max_functions_per_project: int = 50000
    semgrep_command: str = "semgrep"
    semgrep_rules_path: str = "semgrep_rules"
    semgrep_scan_timeout_seconds: int = 120
    semgrep_rule_timeout_seconds: int = 5
    semgrep_max_target_bytes: int = 5 * 1024 * 1024
    semgrep_max_memory_mb: int = 1000
    semgrep_jobs: int = 1
    semgrep_output_max_bytes: int = 20 * 1024 * 1024
    semgrep_enabled: bool = True
    semgrep_debug_targets: bool = False
    max_reference_code_chars: int = 200_000
    max_reference_import_records: int = 100
    max_reference_import_chars: int = 5_000_000
    pipeline_bundle_root: str = "pipeline_bundles"
    pasrank_runtime_url: str = "http://pasrank-runtime:8090"
    pasrank_runtime_timeout_seconds: float = 30.0

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def database_type(self) -> str:
        return self.database_url.split(":", maxsplit=1)[0].split("+", maxsplit=1)[0]


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
