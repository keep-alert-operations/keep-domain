"""Requirements: REV-79; assistant 3 (Q1: search with CEL, at most 20 rows to the model).

A count can break its matches down by alert name, each name with the counts of its own
alerts, so that what a reader says about a name never joins counts of different alerts.
"""

from datetime import UTC, datetime

from keep.cel import compile_expression
from keep.search.counts import (
    BREAKDOWN_NAMES,
    BREAKDOWN_SHARD_SIZE,
    CountQuery,
    CountReader,
    CountState,
    NameBreakdown,
    NameCount,
)

TENANT = "00000000-0000-4000-8000-000000000001"
NOW = datetime(2026, 12, 17, 23, 0, tzinfo=UTC)
STATE = CountState("epoch", 5, 5, 0, NOW.isoformat(), 0, False, "none")
OLDEST = int(datetime(2026, 12, 17, 17, 35, tzinfo=UTC).timestamp() * 1_000_000)
NEWEST = int(datetime(2026, 12, 17, 22, 0, tzinfo=UTC).timestamp() * 1_000_000)


class FakeSearch:
    """Answers one msearch body with a canned total and name aggregation."""

    def __init__(self, total, names):
        self.total, self.names, self.bodies = total, names, []

    def options(self, **_):
        return self

    def open_point_in_time(self, **_):
        return {"id": "pit", "_shards": {"total": 1, "successful": 1, "failed": 0}}

    def close_point_in_time(self, **_):
        return {}

    def msearch(self, searches):
        self.bodies.extend(searches[1::2])
        aggregations = {"next_change": {"scoped": {"at": {"value": None}}}, "names": self.names}
        result = {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "failed": 0},
            "hits": {"total": {"value": self.total, "relation": "eq"}},
            "aggregations": aggregations,
        }
        return {"responses": [result]}


def terms(values, error=0):
    return {
        "doc_count_error_upper_bound": error,
        "sum_other_doc_count": 0,
        "buckets": [{"key": key, "doc_count": count} for key, count in values.items()],
    }


def name(key, count, *, severity, nodes, owners, statuses, error=0, environments=None):
    return {
        "key": key,
        "doc_count": count,
        "severity": terms(severity),
        "node_name": terms(nodes, error),
        "application": terms({"payments": count}),
        "environment": terms(environments if environments is not None else {"production": count}),
        "assignee_id": terms(owners),
        "statuses": {"buckets": {key: {"doc_count": n} for key, n in statuses.items()}},
        "oldest": {"value": float(OLDEST)},
        "newest": {"value": float(NEWEST)},
    }


def read(search):
    expression = compile_expression('display_status != "resolved"')
    return CountReader(search, "index").read(
        {"firing": CountQuery(expression, names=True)},
        TENANT,
        evaluated_at=NOW,
        before=STATE,
        revalidate=lambda: STATE,
    )


def test_a_count_breaks_its_matches_down_by_alert_name():
    replica = name(
        "Replica lag",
        45,
        severity={"critical": 45},
        nodes={"pay-db-1": 23, "pay-db-2": 20},
        owners={"owner-1": 2},
        statuses={"firing": 43, "acknowledged": 2, "resolved": 0},
        environments={"production": 40, "stage": 5},
    )
    names = terms({}) | {"buckets": [replica], "sum_other_doc_count": 20}
    search = FakeSearch(65, names)

    batch = read(search)

    assert batch.counts == {"firing": 65}
    assert batch.names == {
        "firing": NameBreakdown(
            [
                NameCount(
                    "Replica lag",
                    45,
                    {
                        "severity": {"critical": 45},
                        "node_name": {"pay-db-1": 23, "pay-db-2": 20},
                        "application": {"payments": 45},
                        # REV-85: each name counts its environments too.
                        "environment": {"production": 40, "stage": 5},
                        "assignee_id": {"owner-1": 2},
                    },
                    {"node_name": 2, "assignee_id": 43},
                    {"firing": 43, "acknowledged": 2},
                    "2026-12-17T17:35:00+00:00",
                    "2026-12-17T22:00:00+00:00",
                )
            ],
            20,
        )
    }
    aggregation = search.bodies[0]["aggs"]["names"]
    assert aggregation["aggs"]["environment"]["terms"]["size"] == 5
    assert aggregation["terms"] == {
        "field": "name",
        "size": BREAKDOWN_NAMES,
        "shard_size": BREAKDOWN_SHARD_SIZE,
    }
    assert set(aggregation["aggs"]["statuses"]["filters"]["filters"]) == {
        "firing",
        "acknowledged",
        "resolved",
    }


def test_a_list_that_may_miss_terms_leaves_no_breakdown_but_keeps_the_count():
    inexact = name(
        "Replica lag",
        45,
        severity={"critical": 45},
        nodes={"pay-db-1": 23},
        owners={},
        statuses={"firing": 45},
        error=3,
    )
    batch = read(FakeSearch(45, terms({}) | {"buckets": [inexact]}))

    assert (batch.counts, batch.names) == ({"firing": 45}, {"firing": None})
