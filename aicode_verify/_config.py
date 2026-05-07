from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._rules import normalize_rule


@dataclass
class Config:
    fail_on: str = "error"
    output_format: str = "text"
    ignore: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)


def load_config(path: str | None) -> Config:
    config_path = _find_config_path(path)
    if config_path is None:
        return Config()

    try:
        data = _read_toml(config_path)
    except (OSError, ValueError):
        return Config()

    raw = data.get("tool", {}).get("aicode-verify", {})
    return Config(
        fail_on=str(raw.get("fail-on", "error")),
        output_format=str(raw.get("format", "text")),
        ignore=[normalize_rule(str(item)) for item in _as_list(raw.get("ignore", []))],
        exclude=[str(item) for item in _as_list(raw.get("exclude", []))],
    )


def _find_config_path(path: str | None) -> Path | None:
    if path:
        candidate = Path(path)
        return candidate if candidate.exists() else None
    candidate = Path("pyproject.toml")
    return candidate if candidate.exists() else None


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        import tomllib
    except ModuleNotFoundError:
        # aicode-verify: ignore-next-line AV001
        import tomli as tomllib  # type: ignore[no-redef]

    with path.open("rb") as handle:
        return tomllib.load(handle)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]
