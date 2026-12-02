"""One check sends the sign-in its run memoized, in its handshake and in its lint request alike."""

from __future__ import annotations

from pathlib import Path




def _sign_in(home: Path, key: str) -> None:
    credentials = home / ".reporails" / "credentials.yml"
    credentials.parent.mkdir(parents=True, exist_ok=True)
    credentials.write_text(f"api_key: {key}\nsite: https://reporails.com\n", encoding="utf-8")
