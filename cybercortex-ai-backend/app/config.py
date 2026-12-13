"""Runtime configuration. Values come from environment variables (prefix CC_) or a local .env file."""
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
REFERENCE = DATA / "reference"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CC_", env_file=ROOT / ".env", extra="ignore")

    database_url: str = f"sqlite:///{DATA / 'cybercortex.db'}"
    host: str = "127.0.0.1"  # localhost only for the demonstration deployment
    port: int = 8000
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173"]

    raw_dir: Path = DATA / "raw"
    synthetic_dir: Path = DATA / "synthetic"
    upload_dir: Path = DATA / "uploads"
    export_dir: Path = DATA / "exports"
    evaluation_dir: Path = DATA / "evaluation"

    max_upload_mb: int = 50
    max_graph_nodes: int = 1500
    max_page_size: int = 500

    # Optional Neo4j mirror of the knowledge graph (off by default; SQLite is the system of record)
    neo4j_uri: str | None = None
    neo4j_user: str | None = None
    neo4j_password: str | None = None

    # Optional OpenAI-compatible LLM for summarising verified findings (core features never need it)
    llm_base_url: str | None = None
    llm_api_key: str | None = None
    llm_model: str | None = None
    llm_timeout_s: float = 30.0


@lru_cache
def get_settings() -> Settings:
    return Settings()
