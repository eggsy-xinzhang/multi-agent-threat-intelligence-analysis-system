from app.models import (
    AgentLog,
    Evidence,
    IndicatorType,
    InvestigationResult,
    InvestigationState,
    InvestigationStatus,
    Source,
    SourcePlan,
    SourceStatus,
    Verdict,
)


def test_evidence_defaults() -> None:
    e = Evidence(investigation_id="inv-1", source=Source.dns)
    assert e.id
    assert e.verdict == Verdict.unknown
    assert e.error is None
    assert e.raw_data == {}
    assert e.normalized == {}
    assert e.derived_from is None


def test_evidence_derived_from() -> None:
    e = Evidence(
        investigation_id="inv-1", source=Source.whois, derived_from="example.com"
    )
    assert e.derived_from == "example.com"


def test_source_status_values() -> None:
    assert SourceStatus.queried.value == "queried"
    assert SourceStatus.failed.value == "failed"
    assert SourceStatus.skipped.value == "skipped"


def test_source_plan() -> None:
    plan = SourcePlan(
        indicator="example.com",
        type=IndicatorType.domain,
        sources=[Source.dns, Source.whois],
    )
    assert plan.sources == [Source.dns, Source.whois]
    assert SourcePlan(indicator="1.1.1.1", type=IndicatorType.ip).sources == []


def test_agent_log() -> None:
    log = AgentLog(
        investigation_id="inv-1",
        step=1,
        component="dns",
        action="queried",
        detail="example.com -> 93.184.216.34",
    )
    assert log.id
    assert log.step == 1
    assert log.timestamp is not None


def test_investigation_state_defaults() -> None:
    state = InvestigationState(indicator="example.com", type=IndicatorType.domain)
    assert state.id
    assert state.status == InvestigationStatus.running
    assert state.evidence == []
    assert state.logs == []


def test_investigation_result() -> None:
    e = Evidence(investigation_id="inv-1", source=Source.dns)
    log = AgentLog(
        investigation_id="inv-1",
        step=1,
        component="dns",
        action="queried",
        detail="ok",
    )
    result = InvestigationResult(
        id="inv-1",
        indicator="example.com",
        type=IndicatorType.domain,
        status=InvestigationStatus.completed,
        evidence=[e],
        logs=[log],
    )
    assert result.status == InvestigationStatus.completed
    assert len(result.evidence) == 1
    assert len(result.logs) == 1
