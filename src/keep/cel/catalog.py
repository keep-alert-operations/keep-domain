"""Searchable catalog; source ingestion schemas do not expand this vocabulary."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Field:
    kind: str
    nullable: bool = False
    max_bytes: int = 1024
    values: tuple[str, ...] = ()


# The v2 environments (REV-85), as keep.ingestion.native accepts them; production
# is the default and is stored as NULL.
ENVIRONMENTS = ("production", "integration", "stage", "development", "test")
DEFAULT_ENVIRONMENT = "production"

FIELDS = {
    name: Field("string")
    for name in (
        "id",
        "tenant_id",
        "key_field",
        "operator",
        "application",
    )
}
FIELDS.update(
    {
        name: Field("string", True)
        for name in (
            # v2 holds component and v1 holds object; the other is null (REV-77).
            "component",
            "object",
            "node_name",
            "site",
            "name",
            "occurrence_id",
            "acknowledged_by",
            "assignee_id",
            "active_incident_id",
        )
    }
)
FIELDS.update(
    {
        "key_field": Field("string", max_bytes=4096),
        "message": Field("string", max_bytes=32768),
        "impact": Field("string", True, 16384),
        "runbook_url": Field("string", True, 8192),
        # REV-55: system-derived, outside RULE_FIELDS; see alert_provider().
        "provider": Field("enum", True, values=("api", "grafana")),
        "alert_rule_url": Field("string", True, 8192),
        "schema_version": Field("enum", values=("v1", "v2")),
        # REV-85: where a v2 alert comes from; v1 has none. Rows store production
        # as NULL, so read it through alert_environment().
        "environment": Field("enum", True, values=ENVIRONMENTS),
        # v2 severities, then v1 severities as sent (REV-77); clear is the
        # first-seen v1 sentinel.
        "severity": Field(
            "enum", values=("critical", "high", "error", "major", "warning", "clear")
        ),
        "status": Field("enum", values=("firing", "resolved")),
        "acknowledged": Field("bool"),
        "suppressed": Field("bool"),
        "occurrence_number": Field("int"),
        "incident_ids": Field("ids"),
    }
)
FIELDS.update(
    {
        name: Field("time", name in {"opened_at", "resolved_at", "acknowledged_at"})
        for name in (
            "time_created",
            "first_received_at",
            "timestamp",
            "last_received_at",
            "opened_at",
            "resolved_at",
            "acknowledged_at",
        )
    }
)
RULE_FIELDS = frozenset(
    (
        "id",
        "tenant_id",
        "schema_version",
        "key_field",
        "operator",
        "application",
        "component",
        "object",
        "node_name",
        "site",
        "impact",
        "runbook_url",
        "message",
        "name",
        "environment",
        "severity",
        "status",
        "time_created",
        "acknowledged",
        "acknowledged_by",
        "assignee_id",
    )
)

# Keep immutable projection documents and protected v1 evidence byte-compatible.
CORRELATION_FIELDS = RULE_FIELDS - {"assignee_id"}

# display_status is a virtual feed field lowered to these existing indexed fields.
INDEX_FIELDS = dict(FIELDS)
LEGACY_ACK_FIELDS = frozenset({"acknowledged", "acknowledged_by", "acknowledged_at"})
FIELDS["display_status"] = Field("enum", values=("firing", "acknowledged", "resolved"))


def alert_name(alert: dict) -> str | None:
    """Effective name (REV-54): the supplied name, else a v2 alert's key_field.

    Only a supplied name is stored, so records written before names existed and
    proof snapshots that omit an absent name all read the same way. V1 has none.
    """
    name = alert.get("name")
    if name is None and alert.get("schema_version") == "v2":
        return alert.get("key_field")
    return name


def alert_environment(alert: dict) -> str | None:
    """Environment (REV-85): the stored value, else production for a v2 alert.

    Rows store production as NULL, and records and proof snapshots written before
    environments existed have none, so all of them read as production. V1 has none.
    """
    environment = alert.get("environment")
    if environment is None and alert.get("schema_version") == "v2":
        return DEFAULT_ENVIRONMENT
    return environment


def stored_environment(source: dict) -> str | None:
    """The column value for a v2 source payload: NULL for production (REV-85)."""
    environment = source.get("environment")
    return None if environment == DEFAULT_ENVIRONMENT else environment


def alert_provider(alert: dict) -> str | None:
    """Provider (REV-55): the stored value, else api for a v1 row without one.

    Rows and snapshots written before REV-55 hold no provider; a v2 one reads as
    none until the provider backfill stores the value of its latest delivery. Since
    REV-77 Grafana can send v1 too, so a stored provider always wins; a v1 row from
    before REV-55 came through the native route and reads as api.
    """
    provider = alert.get("provider")
    if provider is None and alert.get("schema_version") == "v1":
        return "api"
    return provider


def storage_name(name: str) -> str:
    return "last_received_at" if name == "timestamp" else name
