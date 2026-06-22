"""Storage repository — save / load domain models to/from DB (Layer ④).

All persistence goes through this class; callers never touch ORM or SQL directly.
SQLite → Postgres: change engine URL in db.py; this file is unchanged.
"""

import json
from datetime import datetime

from sqlalchemy.orm import Session

from ..models import Evidence, InvestigationState, InvestigationStatus
from .schema import EvidenceORM, InvestigationORM


class Repository:
    def __init__(self, session: Session) -> None:
        self.session = session

    # ------------------------------------------------------------------
    # Investigations
    # ------------------------------------------------------------------

    def save_investigation(self, state: InvestigationState) -> None:
        """Upsert investigation record from InvestigationState."""
        inv_id = str(state.investigation_id)
        orm = self.session.get(InvestigationORM, inv_id)
        if orm is None:
            orm = InvestigationORM(
                id=inv_id,
                indicator=state.indicator.value,
                indicator_type=state.indicator.type.value if state.indicator.type else "",
                created_at=datetime.utcnow(),
            )
            self.session.add(orm)

        orm.status = state.status.value
        orm.iterations = state.iteration
        if state.stop_reason:
            orm.stop_reason = state.stop_reason.value
        if state.risk:
            orm.risk_score = state.risk.score
            orm.risk_level = state.risk.level.value
            orm.confidence = state.risk.confidence
        if state.status in (
            InvestigationStatus.completed,
            InvestigationStatus.failed,
            InvestigationStatus.uncertain,
        ):
            orm.completed_at = datetime.utcnow()

    def get_investigation(self, investigation_id: str) -> InvestigationORM | None:
        return self.session.get(InvestigationORM, investigation_id)

    # ------------------------------------------------------------------
    # Evidence
    # ------------------------------------------------------------------

    def save_evidence(self, evidence: Evidence, investigation_id: str) -> None:
        """Persist one Evidence item. investigation_id overrides evidence.investigation_id."""
        orm = EvidenceORM(
            id=str(evidence.id),
            investigation_id=investigation_id,
            source=evidence.source.value,
            indicator_value=evidence.indicator_value,
            raw_data=json.dumps(evidence.raw_data),
            normalized=json.dumps(evidence.normalized),
            verdict=evidence.verdict.value,
            confidence=evidence.confidence,
            summary=evidence.summary,
            error=evidence.error,
            fetched_at=evidence.fetched_at,
        )
        self.session.add(orm)

    def get_evidence(self, investigation_id: str) -> list[EvidenceORM]:
        from sqlalchemy import select
        return list(
            self.session.execute(
                select(EvidenceORM).where(EvidenceORM.investigation_id == investigation_id)
            ).scalars()
        )
