"""The "via assistant" history marker (REV-79, assistant 8).

The assistant's approval executor runs each approved item inside ``via_context``.
History written meanwhile records ``via: "assistant"`` and the proposal's ID next to
the user who acted. Only that executor sets it; everything else sees ``None``. The
marker is history metadata: it never reaches Kafka events or the search projection.
"""

from contextlib import contextmanager
from contextvars import ContextVar

VIA_ASSISTANT = "assistant"

_current = ContextVar("keep_history_via", default=None)


@contextmanager
def via_context(proposal_id):
    """Mark history written inside the block as made through ``proposal_id``."""
    token = _current.set({"via": VIA_ASSISTANT, "proposal_id": str(proposal_id)})
    try:
        yield
    finally:
        _current.reset(token)


def current_via():
    """``{"via": "assistant", "proposal_id": str}`` inside ``via_context``, else None."""
    marker = _current.get()
    return dict(marker) if marker is not None else None


def insert_with_via(table, columns, values):
    """An INSERT into a revision table with a ``via`` column (migration 0072).

    Inside ``via_context`` it also writes ``via``; otherwise it names only the given
    columns, so the statement is the one written before 0072. ``table`` and
    ``columns`` are constants of the caller, never input.
    """
    columns, values = list(columns), list(values)
    marker = current_via()
    if marker is not None:
        columns.append("via")
        values.append(marker["via"])
    query = f"INSERT INTO {table}({','.join(columns)}) VALUES({','.join(['%s'] * len(values))})"
    return query, values
