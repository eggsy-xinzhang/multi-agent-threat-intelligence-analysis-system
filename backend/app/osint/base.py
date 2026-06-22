from typing import Protocol

from app.models import Evidence


class Fetcher(Protocol):
    def fetch(self, indicator: str, investigation_id: str) -> Evidence: ...
