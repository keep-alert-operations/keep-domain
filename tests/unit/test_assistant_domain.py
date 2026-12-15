"""Keep assistant support in the shared domain (REV-79, keep-design specs/spec-assistant.md)."""

import asyncio
from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import UUID, uuid4

import base64
import httpx
import pytest
from fastapi.responses import StreamingResponse

import keep.alerts.repository as alert_repository
import keep.http as protocol
import keep.incidents.state as incident_state
from keep.config import (
    Settings,
    assistant_endpoint,
    assistant_settings_problem,
)
from keep.correlation.repository import history_public
from keep.observability import metrics, sli
from keep.observability.catalog import CATALOG, known_field
from keep.shared.via import current_via, insert_with_via, via_context

NOW = datetime(2026, 12, 7, 9, 30, tzinfo=UTC)
TENANT = UUID("00000000-0000-4000-8000-000000000001")
ALERT = UUID("00000000-0000-4000-8000-000000000002")
DANA = UUID("00000000-0000-4000-8000-000000000003")
PROPOSAL = UUID("00000000-0000-4000-8000-0000000000aa")


class Result:
    def __init__(self, row=None):
        self.row = row

    def fetchone(self):
        return self.row

    def __iter__(self):
        return iter(())


class Connection:
    """Answers the statements publish() and activity() run; records every one."""

    def __init__(self):
        self.statements = []

    def execute(self, query, params=None):
        self.statements.append((query, params))
        if "RETURNING change_order,projection_seq" in query:
            return Result({"change_order": 7, "projection_seq": 11, "now": NOW})
        if "FROM principals" in query:
            return Result({"display_name": "Dana Levi"})
        if "clock_timestamp() AS now" in query:
            return Result({"now": NOW})
        return Result()

    @contextmanager
    def pipeline(self):
        yield

    def inserted(self, table):
        return [params for query, params in self.statements if f"INSERT INTO {table}(" in query]


def alert(**changes):
    row = {
        "id": ALERT,
        "tenant_id": TENANT,
        "status": "firing",
        "severity": "critical",
        "application": "checkout",
        "assignee_id": None,
        "suppressed": False,
        "dismissed_until": None,
        "revision": 3,
        "projection_version": 3,
        "occurrence_id": None,
        "schema_version": "v2",
        "timestamp": NOW,
    }
    return {**row, **changes}


def assign(monkeypatch):
    """Assign the alert to Dana through publish(), with repeatable identifiers."""
    counter = iter(range(1, 100))
    monkeypatch.setattr(alert_repository, "uuid4", lambda: UUID(int=next(counter)))
    conn = Connection()
    result = alert_repository.publish(
        conn,
        alert(),
        alert(assignee_id=DANA, revision=4, projection_version=4),
        NOW,
        "set_assignee",
        actor=DANA,
        maintenance_input_recorded=True,
    )
    return conn, result


def test_alert_activity_is_marked_only_inside_the_assistant_context(monkeypatch):
    """Requirements: REV-79; assistant 8 (alert activity evidence.context)."""
    plain, plain_result = assign(monkeypatch)
    with via_context(PROPOSAL):
        marked, marked_result = assign(monkeypatch)
    after, after_result = assign(monkeypatch)

    def evidence(conn):
        (params,) = conn.inserted("alert_activity")
        return params[8].obj

    assert "context" not in evidence(plain)
    assert evidence(marked)["context"] == {"via": "assistant", "proposal_id": str(PROPOSAL)}
    assert "context" not in evidence(after)
    assert current_via() is None
    # The Kafka changed event and the search projection never carry the marker.
    assert marked_result["envelope"] == plain_result["envelope"] == after_result["envelope"]
    assert b"assistant" not in marked_result["envelope"]
    (plain_snapshot,) = plain.inserted("projection_work")
    (marked_snapshot,) = marked.inserted("projection_work")
    assert marked_snapshot[4].obj == plain_snapshot[4].obj
    assert "via" not in marked_snapshot[4].obj and "proposal_id" not in marked_snapshot[4].obj
    (plain_journal,) = plain.inserted("correlation_journal")
    (marked_journal,) = marked.inserted("correlation_journal")
    assert [value.obj for value in marked_journal[3:5]] == [
        value.obj for value in plain_journal[3:5]
    ]


def test_existing_activity_context_is_kept_beside_the_marker(monkeypatch):
    """Requirements: REV-79; assistant 8."""
    monkeypatch.setattr(alert_repository, "uuid4", uuid4)
    conn = Connection()
    with via_context(PROPOSAL):
        alert_repository.publish(
            conn,
            alert(),
            alert(assignee_id=None, revision=4, projection_version=4),
            NOW,
            "eligibility_lost",
            maintenance_input_recorded=True,
            activity_evidence={"principal_id": str(DANA)},
        )
    (params,) = conn.inserted("alert_activity")
    assert params[8].obj["context"] == {
        "principal_id": str(DANA),
        "via": "assistant",
        "proposal_id": str(PROPOSAL),
    }


def test_incident_activity_is_marked_only_inside_the_assistant_context():
    """Requirements: REV-79; assistant 8 (incident activity evidence)."""
    incident = {"tenant_id": TENANT, "id": uuid4()}

    def write():
        conn = Connection()
        incident_state.activity(conn, incident, NOW, DANA, "assigned", {"after": str(DANA)})
        (params,) = conn.inserted("incident_activity")
        return params[6].obj

    before = write()
    with via_context(PROPOSAL):
        marked = write()
    after = write()
    assert "via" not in before and "proposal_id" not in before
    assert marked["via"] == "assistant" and marked["proposal_id"] == str(PROPOSAL)
    assert marked["after"] == str(DANA)
    assert after == before


def test_revision_inserts_name_via_only_inside_the_assistant_context():
    """Requirements: REV-79; assistant 8 (maintenance and correlation revisions)."""
    columns, values = ("tenant_id", "revision"), (TENANT, 2)
    assert insert_with_via("maintenance_revisions", columns, values) == (
        "INSERT INTO maintenance_revisions(tenant_id,revision) VALUES(%s,%s)",
        [TENANT, 2],
    )
    with via_context(PROPOSAL):
        assert insert_with_via("maintenance_revisions", columns, values) == (
            "INSERT INTO maintenance_revisions(tenant_id,revision,via) VALUES(%s,%s,%s)",
            [TENANT, 2, "assistant"],
        )
    assert insert_with_via("correlation_rule_revisions", columns, values)[0].endswith(
        "(tenant_id,revision) VALUES(%s,%s)"
    )


def test_the_context_resets_after_a_failed_item():
    """Requirements: REV-79; assistant 8 (reset in finally)."""
    with pytest.raises(RuntimeError):
        with via_context(PROPOSAL):
            assert current_via() == {"via": "assistant", "proposal_id": str(PROPOSAL)}
            raise RuntimeError("item failed")
    assert current_via() is None


def test_correlation_history_returns_the_marker_with_the_activity():
    """Requirements: REV-79; assistant 8 (correlation rule history)."""
    row = {
        "revision": 2,
        "recorded_at": NOW,
        "snapshot": {"name": "Checkout"},
        "action": "updated",
        "reset_reason": None,
        "changed_fields": ["window"],
        "command_id": uuid4(),
        "actor_id": DANA,
        "actor_label": "Dana Levi",
    }
    assert history_public({**row, "via": "assistant"}, NOW)["activity"]["via"] == "assistant"
    assert history_public({**row, "via": None}, NOW)["activity"]["via"] is None
    # A row read before 0072 has no via column.
    assert history_public(row, NOW)["activity"]["via"] is None


@pytest.mark.parametrize(
    ("method", "path", "seconds"),
    [
        ("POST", f"/api/tenants/{TENANT}/assistant/proposals/{PROPOSAL}/approve", 60),
        ("POST", f"/api/tenants/{TENANT}/assistant/proposals/{PROPOSAL}/cancel", 10),
        ("POST", f"/api/tenants/{TENANT}/assistant/proposals/{PROPOSAL}/undo", 10),
        ("POST", f"/api/tenants/{TENANT}/assistant/chats/{PROPOSAL}/messages", 10),
        ("GET", f"/api/tenants/{TENANT}/assistant/proposals/{PROPOSAL}/approve", 10),
        ("GET", f"/api/tenants/{TENANT}/assistant/status", 10),
        ("POST", f"/api/tenants/{TENANT}/alerts/{ALERT}/commands", 10),
        ("POST", f"/api/tenants/{TENANT}/operators", 100),
        ("GET", f"/api/tenants/{TENANT}/operators", 10),
        ("POST", "/api/ingest/v2/alerts", 5),
    ],
)
def test_request_budgets(method, path, seconds):
    """Requirements: REV-79; assistant 5 (approve 60 s); SC 6."""
    assert protocol.request_seconds(method, path) == seconds


def application(monkeypatch):
    monkeypatch.setattr("keep.clock_health.require_clock_health", lambda settings, *, cache: None)
    app = protocol.create_http_app(None)
    app.state.settings = SimpleNamespace(environment="development", role="product-api")
    return app


@pytest.mark.asyncio
async def test_the_middleware_gives_approve_its_budget(monkeypatch):
    """Requirements: REV-79; assistant 5 (approve 60 s)."""
    budgets = []

    def recording(value):
        budgets.append(value)
        return asyncio.timeout(None)

    monkeypatch.setattr(
        protocol, "asyncio", SimpleNamespace(timeout=recording, to_thread=asyncio.to_thread)
    )
    app = application(monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://keep.test"
    ) as client:
        base = f"/api/tenants/{TENANT}/assistant/proposals/{PROPOSAL}"
        await client.post(base + "/approve", json={"command_id": str(uuid4())})
        await client.post(base + "/cancel", json={"command_id": str(uuid4())})
        await client.get(f"/api/tenants/{TENANT}/assistant/status")
    assert budgets == [60, 10, 10]


@pytest.mark.asyncio
async def test_a_started_stream_outlives_the_request_budget(monkeypatch):
    """Requirements: REV-79; assistant 4 and 5 (the turn streams past 10 s)."""
    monkeypatch.setattr(protocol, "request_seconds", lambda method, path: 0.2)
    app = application(monkeypatch)
    turn = f"/api/tenants/{TENANT}/assistant/chats/{PROPOSAL}/messages"

    @app.post(turn)
    async def message():
        async def events():
            yield "event: turn\ndata: {}\n\n"
            await asyncio.sleep(0.5)
            yield "event: done\ndata: {}\n\n"

        return StreamingResponse(events(), media_type="text/event-stream")

    @app.post(f"/api/tenants/{TENANT}/assistant/chats")
    async def slow():
        await asyncio.sleep(0.5)
        return {"data": {}}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://keep.test"
    ) as client:
        streamed = await client.post(turn, json={"command_id": str(uuid4())})
        refused = await client.post(
            f"/api/tenants/{TENANT}/assistant/chats", json={"command_id": str(uuid4())}
        )
    assert streamed.status_code == 200
    assert streamed.text == "event: turn\ndata: {}\n\nevent: done\ndata: {}\n\n"
    assert streamed.headers["Cache-Control"] == "private, no-store, no-transform"
    # Before a response starts, the budget still applies.
    assert refused.status_code == 503
    assert refused.json()["error"]["code"] == "request_timeout"


@pytest.mark.parametrize(
    ("method", "route"),
    [
        ("GET", "/api/tenants/{tenant_id}/assistant/status"),
        ("GET", "/api/tenants/{tenant_id}/assistant/chats"),
        ("POST", "/api/tenants/{tenant_id}/assistant/chats"),
        ("GET", "/api/tenants/{tenant_id}/assistant/chats/{chat_id}"),
        ("POST", "/api/tenants/{tenant_id}/assistant/chats/{chat_id}/messages"),
        ("POST", "/api/tenants/{tenant_id}/assistant/proposals/{proposal_id}/approve"),
        ("POST", "/api/tenants/{tenant_id}/assistant/proposals/{proposal_id}/cancel"),
        ("POST", "/api/tenants/{tenant_id}/assistant/proposals/{proposal_id}/prepare-again"),
        ("POST", "/api/tenants/{tenant_id}/assistant/proposals/{proposal_id}/undo"),
    ],
)
def test_assistant_routes_have_their_own_class_outside_every_objective(method, route):
    """Requirements: REV-79; assistant 12; observability 8."""
    assert sli.classify(method, route) == "assistant"
    assert "assistant" in sli.CLASSES
    for status, code in ((200, None), (503, "assistant_not_configured"), (429, "assistant_busy")):
        assert sli.outcome("assistant", status, code) == ("excluded", "assistant")
    assert sli.outcome("assistant", None, closed=True) == ("excluded", "assistant")


def test_neighbouring_routes_keep_their_class():
    """Requirements: REV-79; observability 8."""
    assert sli.classify("GET", "/api/tenants/{tenant_id}/assistants") == "read"
    assert sli.classify("GET", "/api/tenants/{tenant_id}/alerts/{alert_id}") == "read"
    assert sli.classify("POST", "/api/tenants/{tenant_id}/alerts/{alert_id}/commands") == "command"


def test_assistant_log_events_carry_only_identifiers_counts_outcomes_and_durations():
    """Requirements: REV-79; assistant 12; observability 4 and 5."""
    assert CATALOG["assistant_turn"].required == ("chat_id", "turn_id", "outcome")
    assert CATALOG["assistant_approval"].required == (
        "proposal_id",
        "outcome",
        "items_applied",
        "items_not_applied",
    )
    for name in (
        "chat_id",
        "turn_id",
        "proposal_id",
        "steps",
        "tool_calls",
        "items_applied",
        "items_not_applied",
        "model_seconds",
        "duration",
    ):
        assert known_field(name), name
    for name in ("text", "message", "cel", "url", "api_key", "arguments"):
        assert not known_field(name), name


def test_assistant_learning_events_name_numbers_and_types_only():
    """Requirements: REV-82; assistant 12; observability 4 and 5."""
    assert CATALOG["assistant_review"].required == ("chat_id", "outcome")
    assert CATALOG["assistant_problem"].required == ("problem_number", "outcome", "reason")
    assert CATALOG["assistant_memory"].required == ("outcome",)
    for name in ("problem_number", "problems", "refused", "learned", "count", "duration"):
        assert known_field(name), name
    for name in ("wrong", "needs_fixing", "example", "key", "value", "names"):
        assert not known_field(name), name


def test_assistant_metric_labels_are_allowed():
    """Requirements: REV-79; assistant 12; observability 7."""
    assert {"outcome", "provider", "tool", "state", "kind"} <= metrics.ALLOWED_LABELS


def test_the_review_service_alone_starts_without_a_wrapping_key(monkeypatch):
    """Requirements: REV-82; worker scope 7."""
    for name in ("KEEP_WRAPPING_KEY", "KEEP_WRAPPING_KEYRING", "KEEP_ROLE"):
        monkeypatch.delenv(name, raising=False)
    plain = {"database_url": "unused", "deployment_epoch": "test"}
    assert Settings(role="assistant-review", **plain).wrapping_key is None
    for role in ("product-api", "correlation"):
        with pytest.raises(ValueError, match="wrapping key"):
            Settings(role=role, **plain)
    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(role="assistant-review", deployment_epoch="test")


SECRET_URL = "https://key-in-path.models.internal:8443/v1?token=s3cret-url"
SECRET_KEY = "sk-very-secret-key"


def settings(monkeypatch, **values):
    for name in ("PROVIDER", "URL", "MODEL", "API_KEY", "CA_FILE"):
        monkeypatch.delenv("KEEP_ASSISTANT_" + name, raising=False)
    monkeypatch.delenv("KEEP_WRAPPING_KEYRING", raising=False)
    return Settings(
        database_url="unused",
        deployment_epoch="test",
        wrapping_key=base64.b64encode(b"k" * 32).decode(),
        **values,
    )


def test_no_assistant_settings_means_off_without_a_warning(monkeypatch):
    """Requirements: REV-79; assistant 11."""
    configured = settings(monkeypatch)
    assert assistant_settings_problem(configured) is None
    assert assistant_endpoint(configured) is None
    blank = settings(
        monkeypatch,
        assistant_provider="",
        assistant_url=" ",
        assistant_model="",
        assistant_api_key="",
        assistant_ca_file="",
    )
    assert assistant_settings_problem(blank) is None
    assert assistant_endpoint(blank) is None


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
def test_usable_assistant_settings_turn_it_on(monkeypatch, tmp_path, provider):
    """Requirements: REV-79; assistant 11."""
    ca = tmp_path / "company-ca.pem"
    ca.write_text("synthetic", encoding="utf-8")
    configured = settings(
        monkeypatch,
        environment="production",
        assistant_provider=provider,
        assistant_url=SECRET_URL,
        assistant_model="gpt-4.1",
        assistant_api_key=SECRET_KEY,
        assistant_ca_file=str(ca),
    )
    assert assistant_settings_problem(configured) is None
    endpoint = assistant_endpoint(configured)
    assert (endpoint.provider, endpoint.url, endpoint.model) == (provider, SECRET_URL, "gpt-4.1")
    assert endpoint.api_key == SECRET_KEY and endpoint.ca_file == ca
    for shown in (repr(endpoint), repr(configured), str(configured)):
        assert "s3cret" not in shown and SECRET_KEY not in shown
    # The key is optional.
    keyless = settings(
        monkeypatch, assistant_provider=provider, assistant_url=SECRET_URL, assistant_model="m"
    )
    assert assistant_endpoint(keyless).api_key is None


@pytest.mark.parametrize(
    ("environment", "url", "usable"),
    [
        ("development", "http://127.0.0.1:58092/v1", True),
        ("development", "http://localhost:58092", True),
        ("development", "http://[::1]:58092", True),
        ("development", "http://models.internal/v1", False),
        ("production", "http://127.0.0.1:58092/v1", False),
        ("staging", "http://localhost:58092", False),
        ("production", "https://models.internal/v1", True),
        ("production", "https://user:pass@models.internal/v1", False),
        ("production", "https://models.internal/v1#part", False),
        ("production", "https:///v1", False),
        ("production", "ftp://models.internal", False),
        ("production", "https://models.internal:99999", False),
        ("production", "https://models internal", False),
    ],
)
def test_the_address_must_be_https_or_loopback_http_in_development(
    monkeypatch, environment, url, usable
):
    """Requirements: REV-79; assistant 11."""
    configured = settings(
        monkeypatch,
        environment=environment,
        assistant_provider="openai",
        assistant_url=url,
        assistant_model="gpt-4.1",
    )
    problem = assistant_settings_problem(configured)
    assert (problem is None) is usable
    assert (assistant_endpoint(configured) is not None) is usable
    if not usable:
        assert problem.startswith("KEEP_ASSISTANT_URL ")
        assert url not in problem and "models" not in problem and "pass" not in problem


@pytest.mark.parametrize(
    ("values", "setting"),
    [
        ({"assistant_url": SECRET_URL, "assistant_model": "m"}, "KEEP_ASSISTANT_PROVIDER"),
        (
            {"assistant_provider": "gpt", "assistant_url": SECRET_URL, "assistant_model": "m"},
            "KEEP_ASSISTANT_PROVIDER",
        ),
        (
            {"assistant_provider": "OpenAI", "assistant_url": SECRET_URL, "assistant_model": "m"},
            "KEEP_ASSISTANT_PROVIDER",
        ),
        ({"assistant_provider": "openai", "assistant_model": "m"}, "KEEP_ASSISTANT_URL"),
        ({"assistant_provider": "openai", "assistant_url": SECRET_URL}, "KEEP_ASSISTANT_MODEL"),
        (
            {"assistant_provider": "anthropic", "assistant_url": SECRET_URL, "assistant_model": "a\nb"},
            "KEEP_ASSISTANT_MODEL",
        ),
        (
            {
                "assistant_provider": "openai",
                "assistant_url": SECRET_URL,
                "assistant_model": "m",
                "assistant_api_key": "sk-very secret\nkey",
            },
            "KEEP_ASSISTANT_API_KEY",
        ),
        (
            {
                "assistant_provider": "openai",
                "assistant_url": SECRET_URL,
                "assistant_model": "m",
                "assistant_ca_file": "missing-ca.pem",
            },
            "KEEP_ASSISTANT_CA_FILE",
        ),
        ({"assistant_api_key": SECRET_KEY}, "KEEP_ASSISTANT_PROVIDER"),
    ],
)
def test_an_unusable_setting_names_itself_never_its_value(monkeypatch, tmp_path, values, setting):
    """Requirements: REV-79; assistant 11; observability 4."""
    monkeypatch.chdir(tmp_path)
    configured = settings(monkeypatch, environment="production", **values)
    problem = assistant_settings_problem(configured)
    assert problem.startswith(setting + " ")
    assert assistant_endpoint(configured) is None
    # Only the setting's name: none of the given values (single letters aside).
    for value in values.values():
        assert len(value) < 2 or value not in problem
    assert "s3cret" not in problem and "secret" not in problem and "missing" not in problem


def test_unusable_values_from_the_environment_never_stop_the_process(monkeypatch):
    """Requirements: REV-79; assistant 11 (start-up never fails)."""
    for name in ("PROVIDER", "URL", "MODEL", "API_KEY", "CA_FILE"):
        monkeypatch.delenv("KEEP_ASSISTANT_" + name, raising=False)
    monkeypatch.delenv("KEEP_WRAPPING_KEYRING", raising=False)
    monkeypatch.setenv("KEEP_ASSISTANT_PROVIDER", "gemini")
    monkeypatch.setenv("KEEP_ASSISTANT_URL", "not a url")
    monkeypatch.setenv("KEEP_ASSISTANT_MODEL", "")
    monkeypatch.setenv("KEEP_ASSISTANT_API_KEY", " ")
    monkeypatch.setenv("KEEP_ASSISTANT_CA_FILE", "/nowhere/ca.pem")
    configured = Settings(
        database_url="unused",
        deployment_epoch="test",
        wrapping_key=base64.b64encode(b"k" * 32).decode(),
    )
    assert configured.assistant_model is None and configured.assistant_api_key is None
    assert assistant_settings_problem(configured).startswith("KEEP_ASSISTANT_PROVIDER ")
    assert assistant_endpoint(configured) is None
