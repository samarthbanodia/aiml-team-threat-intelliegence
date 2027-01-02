"""Settings, read from environment variables or a .env file. See .env.example."""

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    ollama_base_url: str = "http://localhost:11434/v1"
    llm_model: str = "qwen3.5:9b"
    embed_model: str = "nomic-embed-text"
    llm_temperature: float = 0
    llm_timeout: float = 600
    llm_reasoning: str = "none"

    data_dir: Path = Path("data/output")
    k_hops: int = 1
    context_tokens: int = 5000

    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = ""

    @property
    def mitre_path(self) -> Path:
        return self.data_dir / "mitre.json"

    @property
    def chunks_dir(self) -> Path:
        return self.data_dir / "chunks"

    @property
    def extractions_dir(self) -> Path:
        return self.data_dir / "extractions"

    @property
    def mappings_path(self) -> Path:
        return self.data_dir / "technique_mappings.json"

    @property
    def graph_path(self) -> Path:
        return self.data_dir / "graph.json"
