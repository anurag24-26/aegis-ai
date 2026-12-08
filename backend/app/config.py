from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    app_name: str = "AegisAI Firewall"
    environment: str = "development"
    groq_api_key: str = ""
    mongodb_uri: str = ""

    # Groq models
    groq_primary_model: str = "llama-3.3-70b-versatile"
    groq_judge_model: str = "llama-3.1-8b-instant"

    # Guardrail thresholds
    injection_risk_threshold: float = 0.75
    injection_judge_min_score: float = 0.35
    injection_fail_closed: bool = False   # block gray-zone prompts if the judge errors
    hallucination_min_score: float = 0.60
    max_prompt_length: int = 4000
    max_context_length: int = 12000

    # Security
    cors_origins: list[str] = ["http://localhost:5500", "http://127.0.0.1:5500", "null"]  # "null" = file:// dashboard
    audit_hash_secret: str = "change-me-in-env"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    @property
    def has_groq_key(self) -> bool:
        return bool(self.groq_api_key) and self.groq_api_key != "your_groq_api_key_here"

settings = Settings()
