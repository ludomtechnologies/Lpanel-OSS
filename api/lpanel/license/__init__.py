import sys
from pathlib import Path


def release_directory() -> Path:
    return Path(sys.prefix).parent


def release_version() -> str:
    try:
        return (
            (release_directory() / "VERSION")
            .read_text(encoding="utf-8")
            .removesuffix("\n")
        )
    except FileNotFoundError:
        return "dev"
