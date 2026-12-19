from datetime import timedelta
from uuid import UUID, uuid4

from keep.alerts.dismissal import apply_dismissal, clear_dismissal, dismissal_recorded, expire_dismissal
from keep.cel.catalog import stored_environment
from keep.ingestion.native import native_time
from keep.operators.grafana import rule_url
from keep.shared.errors import AppError

SEMANTIC_FIELDS = (
    "message",
    "status",
    "source_suppressed",
    "suppressed",
    "severity",
    "time_created",
    "occurrence_id",
    "occurrence_number",
    "opened_at",
    "resolved_at",
    "acknowledged",
    "acknowledged_by",
    "acknowledged_at",
    "assignee_id",
    "dismissed_until",
)


def delivery_provider(item):
    """Provider and Grafana alert rule URL of one delivery (REV-55).

    Only the Grafana adapter records an adapter version, and its retained
    original member carries the rule URL. Native v1 and v2 are api, with none.
    """
    if not item.get("adapter_version"):
        return "api", None
    raw = item.get("raw_json")
    return "grafana", rule_url(bytes(raw)) if raw is not None else None


def apply_source(previous, item):
    """Apply one delivery; v1 is stored as sent (REV-77), v2 unchanged.

    A v1 alert keeps `object` (with `component` null) and its severity error,
    major or warning; `clear` resolves and keeps the last real severity, and is
    stored only as the first-seen value. The caller converts a stored v1 row that
    still holds the old vocabulary (keep.alerts.v1_native) before calling this.
    """
    source = item["payload"]
    when = item["received_at"]
    v1 = item["version"] == "v1"
    provider, alert_rule_url = delivery_provider(item)
    status = (
        ("resolved" if source["severity"] == "clear" else "firing")
        if v1
        else ("resolved" if source["status"] == "resolved" else "firing")
    )
    severity = source["severity"]
    source_suppressed = not v1 and source["status"] == "suspended"
    if previous is None:
        current = {
            "id": uuid4(),
            "tenant_id": item["tenant_id"],
            "schema_version": item["version"],
            "key_field": item["key_field"],
            "operator": source["operator"] if v1 else str(item["operator_id"]),
            "application": source["application"],
            "component": None if v1 else source["component"],
            "object": source["object"] if v1 else None,
            "node_name": source.get("node_name"),
            "site": source.get("site"),
            "impact": source.get("impact"),
            "runbook_url": source.get("runbook_url"),
            # Follow the latest delivery, outside the identity and revision (REV-55).
            "provider": provider,
            "alert_rule_url": alert_rule_url,
            "message": source["message"],
            # Part of the v2 identity, so later deliveries never change it (REV-54).
            "name": source.get("name"),
            # Also part of the v2 identity; production is stored as NULL (REV-85).
            "environment": stored_environment(source),
            "severity": severity,
            "status": status,
            "source_suppressed": source_suppressed,
            "suppressed": source_suppressed,
            "time_created": native_time(source["time_created"]),
            "first_received_at": when,
            "timestamp": when,
            "occurrence_id": None,
            "occurrence_number": 0,
            "opened_at": None,
            "resolved_at": when if status == "resolved" else None,
            "acknowledged": False,
            "acknowledged_by": None,
            "acknowledged_at": None,
            "assignee_id": None,
            "revision": 1,
            "projection_version": 1,
            "history_id": item["id"],
            "last_source_activity": when,
            "retention_at": when + timedelta(days=90) if status == "resolved" else None,
        }
        if status == "firing":
            open_occurrence(current, when)
        return current, True
    current = dict(previous)
    if v1 and source["severity"] != "clear":
        if current["severity"] not in ("clear", severity):
            raise AppError("identity_conflict", "Fixed severity differs.", 409)
        current["severity"] = severity
    current["message"] = source["message"]
    current["provider"] = provider
    current["alert_rule_url"] = alert_rule_url
    current["source_suppressed"] = source_suppressed
    current["suppressed"] = (
        source_suppressed  # maintenance reducer must run before publication when enabled
    )
    if current["status"] != status:
        current["status"] = status
        if status == "firing":
            current["time_created"] = native_time(source["time_created"])
            open_occurrence(current, when)
        else:
            current["resolved_at"] = when
            current["retention_at"] = when + timedelta(days=90)
    # The first source input at or after a dismissal's end clears it (REV-49).
    expire_dismissal(current, when)
    current["timestamp"] = max(current["timestamp"], when)
    current["last_source_activity"] = max(current["last_source_activity"], when)
    current["history_id"] = item["id"]
    changed = any(current.get(f) != previous.get(f) for f in SEMANTIC_FIELDS)
    current["revision"] += int(changed)
    current["projection_version"] += 1
    return current, changed


def open_occurrence(current, when):
    current.update(
        occurrence_id=uuid4(),
        occurrence_number=current["occurrence_number"] + 1,
        opened_at=when,
        resolved_at=None,
        retention_at=None,
        acknowledged=False,
        acknowledged_by=None,
        acknowledged_at=None,
        assignee_id=None,
    )
    # A new occurrence ends a dismissal early.
    if dismissal_recorded(current):
        clear_dismissal(current)


def apply_command(current, kind, value, actor, when):
    if kind not in {"set_status", "set_assignee", "set_dismissal"}:
        raise AppError("invalid_command", "Use assignment to acknowledge an alert.", 422)
    result = dict(current)
    # A command applied at or after a dismissal's end records that it ended.
    expire_dismissal(result, when)
    if kind == "set_status" and result["status"] != value:
        result["status"] = value
        if value == "firing":
            open_occurrence(result, when)
            result["last_source_activity"] = when
        else:
            result.update(resolved_at=when, retention_at=when + timedelta(days=90))
    elif kind == "set_assignee":
        result["assignee_id"] = UUID(value) if value is not None else None
    elif kind == "set_dismissal":
        apply_dismissal(result, value, actor, when)
    changed = any(result.get(f) != current.get(f) for f in SEMANTIC_FIELDS)
    if changed:
        result["revision"] += 1
        result["projection_version"] += 1
    return result, changed
