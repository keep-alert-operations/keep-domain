from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from keep.alerts.lifecycle import apply_source
from keep.alerts.presentation import present_alert
from keep.cel import CELValidationError, compile_expression
from keep.cel.catalog import (
    CORRELATION_FIELDS,
    ENVIRONMENTS,
    FIELDS,
    RULE_FIELDS,
    alert_environment,
)
from keep.configuration.models import COLUMNS, GROUPABLE, SORTABLE, PresetDefinition
from keep.correlation.evidence import GroupField, group_key, validate_group_fields
from keep.correlation.runtime import _fields
from keep.ingestion.native import ENVIRONMENTS as NATIVE_ENVIRONMENTS, canonical, identity
from keep.maintenance.processing import _snapshot
from keep.search import counts, reader
from keep.search.projection import SORTABLE as SEARCH_SORTABLE
from keep.search.projection import Projection, build_document, index_mapping
from keep.serialization import wire

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
OPERATOR = uuid4()


def v2(**extra):
    return {
        "application": "pay",
        "component": "api",
        "message": "Checkout failing",
        "severity": "critical",
        "status": "firing",
        "site": "dc1",
        "impact": "Orders fail",
        "runbook_url": "https://example.org/runbook",
        "time_created": "19-12-2026 11:59:00",
        **extra,
    }


def created(payload, version="v2"):
    key = identity(payload, version, OPERATOR)[0]
    current, _ = apply_source(
        None,
        {
            "payload": payload,
            "received_at": NOW,
            "version": version,
            "tenant_id": uuid4(),
            "id": uuid4(),
            "key_field": key,
            "operator_id": OPERATOR,
        },
    )
    return current


def test_catalog_and_native_contract_list_the_same_environments():
    """Requirements: alert operations 1, 3 (REV-85)."""
    assert ENVIRONMENTS == NATIVE_ENVIRONMENTS
    assert ENVIRONMENTS[0] == "production"


def test_production_is_stored_as_null_and_read_back_as_production(v1):
    """Requirements: alert operations 3 (REV-85)."""
    left_out = created(v2())
    sent = created(v2(environment="production"))
    stage = created(v2(environment="stage"))
    legacy = created(v1, "v1")
    assert left_out["environment"] is None and sent["environment"] is None
    assert left_out["key_field"] == sent["key_field"] != stage["key_field"]
    assert stage["environment"] == "stage"
    assert legacy["environment"] is None
    assert alert_environment(left_out) == alert_environment(sent) == "production"
    assert alert_environment(stage) == "stage"
    assert alert_environment(legacy) is None
    # Rows and snapshots written before the field existed have no key at all.
    assert alert_environment({"schema_version": "v2"}) == "production"
    assert present_alert(left_out)["environment"] == "production"
    assert present_alert(stage)["environment"] == "stage"
    assert present_alert(legacy)["environment"] is None
    assert "environment" not in present_alert({"id": "partial"})


def test_environment_is_fixed_once_the_alert_exists():
    """Requirements: alert operations 7 (REV-85)."""
    current = created(v2(environment="test"))
    item = {
        "payload": v2(environment="test", message="Still failing", status="resolved"),
        "received_at": NOW + timedelta(minutes=1),
        "version": "v2",
        "key_field": current["key_field"],
        "id": uuid4(),
    }
    updated, changed = apply_source(current, item)
    assert changed and updated["environment"] == "test"


def test_catalog_offers_environment_to_feed_rules_presets_and_breakdowns():
    """Requirements: alert operations 3; REV-44; REV-79; REV-85."""
    spec = FIELDS["environment"]
    assert spec.kind == "enum" and spec.nullable and spec.values == ENVIRONMENTS
    assert "environment" in RULE_FIELDS and "environment" in CORRELATION_FIELDS
    assert {"environment"} <= SORTABLE <= COLUMNS and "environment" in GROUPABLE
    assert "environment" in SEARCH_SORTABLE and "environment" in reader.GROUPABLE
    assert "environment" in counts.BREAKDOWN_FIELDS
    assert reader.group_filter("environment", "stage", NOW) == {
        "term": {"environment": "stage"}
    }
    assert reader.group_filter("environment", None, NOW) == {
        "term": {"missing_environment": True}
    }
    mapping = index_mapping()["properties"]
    assert mapping["environment"]["type"] == "keyword"
    assert mapping["missing_environment"] == {"type": "boolean"}
    # The server accepts it in any tenant; Global hides it in the UI, as Site.
    preset = PresetDefinition.model_validate(
        {
            "name": "Stage",
            "cel": 'environment == "stage"',
            "sort": [{"field": "environment", "direction": "asc"}],
            "columns": ["severity", "environment"],
            "group_by": "environment",
        }
    )
    assert preset.group_by == "environment"


@pytest.mark.parametrize("rule", [False, True])
def test_cel_environment_reads_production_for_rows_without_one(v1, rule):
    """Requirements: alert operations 3, 4 (REV-85); plan A5 and A7."""
    production = created(v2())
    stage = created(v2(environment="stage"))
    legacy = created(v1, "v1")
    is_stage = compile_expression('environment == "stage"', rule=rule)
    is_production = compile_expression('environment == "production"', rule=rule)
    assert is_stage.evaluate(stage, NOW) and not is_stage.evaluate(production, NOW)
    assert is_production.evaluate(production, NOW) and not is_production.evaluate(stage, NOW)
    # A proof snapshot or row from before the field has no key and reads as production.
    older = {k: v for k, v in production.items() if k != "environment"}
    assert is_production.evaluate(older, NOW)
    # V1 has none.
    assert not is_production.evaluate(legacy, NOW) and not is_stage.evaluate(legacy, NOW)


def test_cel_refuses_an_environment_outside_the_five():
    """Requirements: alert operations 3 (REV-85)."""
    with pytest.raises(CELValidationError):
        compile_expression('environment == "prod"')


def test_maintenance_proof_of_production_alerts_is_unchanged(v1):
    """Requirements: maintenance 6; alert operations 5 (REV-85); plan A7."""
    production = created(v2(name="Checkout errors"))
    snapshot = _snapshot(production)
    assert "environment" not in snapshot
    # Byte-identical to the snapshot recorded before environments existed.
    before = {k: production[k] for k in sorted(RULE_FIELDS - {"object", "environment"})}
    before["time_created"] = before["time_created"].astimezone(UTC)
    assert canonical(snapshot) == canonical(wire(before))
    assert "environment" not in _snapshot(created(v2(environment="production")))
    assert "environment" not in _snapshot(created(v1, "v1"))
    assert _snapshot(created(v2(environment="stage")))["environment"] == "stage"
    # A row written by code from before REV-85 has no environment key and still
    # gives proof.
    older = {k: v for k, v in production.items() if k != "environment"}
    assert canonical(_snapshot(older)) == canonical(snapshot)


def test_correlation_groups_stage_and_production_apart():
    """Requirements: correlation 3; alert operations 5 (REV-85); plan A8."""
    production = created(v2())
    stage = created(v2(environment="stage"))
    older = {k: v for k, v in wire(production).items() if k != "environment"}
    assert _fields(older)["environment"] == "production"
    assert _fields(wire(production))["environment"] == "production"
    assert _fields(wire(stage))["environment"] == "stage"
    fields = (GroupField("application", "string"), GroupField("environment", "string"))
    validate_group_fields(fields)
    assert group_key(fields, older) == group_key(fields, _fields(wire(production)))
    assert group_key(fields, wire(stage)) != group_key(fields, wire(production))
    assert group_key(fields, wire(stage)).canonical == (
        b'[["application","string","pay"],["environment","string","stage"]]'
    )


def document(current):
    snapshot = dict(wire(current), live=True, notes=[], incident_ids=[], active_incident_id=None)
    snapshot["last_received_at"] = snapshot["timestamp"]
    return build_document(Projection(str(current["tenant_id"]), 1, str(current["id"]), 1, snapshot))


def test_search_document_carries_the_environment_but_no_token(v1):
    """Requirements: alert operations 3; alerts technical 6 (REV-85); plan A11."""
    stage = document(created(v2(environment="stage")))
    assert stage["environment"] == stage["display"]["environment"] == "stage"
    assert stage["missing_environment"] is False
    assert "stage" not in stage["search_tokens"]
    production = document(created(v2()))
    assert production["environment"] == "production"
    assert production["missing_environment"] is False
    legacy = document(created(v1, "v1"))
    assert legacy["environment"] is None and legacy["missing_environment"] is True
