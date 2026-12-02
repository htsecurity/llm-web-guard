from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError


class Config(BaseModel):
    fail_on: Literal["none", "low", "medium", "high", "critical"] = "high"
    disable: list[str] = Field(default_factory=list)
    exclude: list[str] = Field(default_factory=list)
    baseline: str | None = None
    ai_provider: Literal["auto", "ollama", "openrouter"] = "auto"
    ai_model: str | None = None
    ai_max: int = Field(default=3, ge=1, le=20)
    ai_budget: int = Field(default=0, ge=0)


def load_config(root: Path, explicit_path: str | Path | None = None) -> Config:
    if explicit_path:
        path = Path(explicit_path)
        if not path.is_absolute():
            path = root / path
        return _read_config(path)

    standalone = root / "llm-web-guard.toml"
    if standalone.is_file():
        return _read_config(standalone)

    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise ValueError(f"Could not read {pyproject}: {error}") from error
        section = data.get("tool", {}).get("llm-web-guard")
        if section is not None:
            return _validate(section, pyproject)
    return Config()


def _read_config(path: Path) -> Config:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as error:
        raise ValueError(f"Could not read config {path}: {error}") from error
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"Invalid TOML in {path}: {error}") from error
    return _validate(data, path)


def _validate(data: object, path: Path) -> Config:
    try:
        return Config.model_validate(data)
    except ValidationError as error:
        raise ValueError(f"Invalid config in {path}: {error}") from error
