"""Bounded exact count batches sharing one PIT and one database query clock."""

from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
import time
from typing import Callable
from uuid import uuid4

from keep.cel import CompiledExpression
from keep.cel.catalog import FIELDS
from keep.cel.compiler import PROFILE, epoch_us
from keep.shared.errors import AppError, unavailable
from .projection import assert_complete
from .reader import _status_predicates
from .text import query_tokens


# An incident count panel counts at most this many distinct incidents; more is
# reported unavailable rather than as a partial number (REV-69).
MAX_INCIDENTS = 10_000
# A name breakdown lists the most frequent alert names and, for each, the most frequent
# values of these fields; what it doesn't list it counts (REV-79). Each shard returns up
# to BREAKDOWN_SHARD_SIZE terms, so that the lists are exact unless a shard holds more.
BREAKDOWN_NAMES, BREAKDOWN_VALUES, BREAKDOWN_SHARD_SIZE = 8, 5, 1000
BREAKDOWN_FIELDS = ("severity", "node_name", "application", "environment", "assignee_id")


@dataclass(frozen=True)
class CountQuery:
    expression: CompiledExpression
    q: str = ""
    include_suppressed: bool = False
    # Also report how many matching alerts each active incident owns (REV-69).
    incidents: bool = False
    # Also break the matches down by alert name (REV-79).
    names: bool = False


@dataclass(frozen=True)
class NameCount:
    """One alert name among a count's matches, with the counts of its own alerts only."""

    name: str
    count: int
    # Field -> its most frequent values among this name's alerts -> their count.
    values: dict[str, dict[str, int]]
    # Field -> this name's alerts with an unlisted value or none.
    other: dict[str, int]
    statuses: dict[str, int]
    oldest: str | None
    newest: str | None


@dataclass(frozen=True)
class NameBreakdown:
    names: list[NameCount]
    # Matches with an unlisted name or none.
    other: int


@dataclass(frozen=True)
class CountState:
    index_epoch: str
    committed_seq: int
    searchable_seq: int
    purge_generation: int
    verified_at: str | None
    maintenance_generation: int
    maintenance_pending: bool
    maintenance_completion: str

    def consistency(self):
        return (
            self.index_epoch,
            self.purge_generation,
            self.maintenance_generation,
            self.maintenance_pending,
            self.maintenance_completion,
        )


@dataclass(frozen=True)
class CountBatch:
    observation_id: str
    counts: dict[str, int]
    evaluated_at: str
    watermark: dict
    observed: dict
    updating: bool
    updating_suppression: bool
    next_change_at: str | None = None
    # Per key of an ``incidents`` query: active incident ID -> its matching alerts, or
    # None when more than MAX_INCIDENTS incidents match (REV-69).
    incidents: dict[str, dict[str, int] | None] | None = None
    # Per key of a ``names`` query: its name breakdown, or None when a shard's list may
    # have missed terms, so the counts could be low (REV-79).
    names: dict[str, NameBreakdown | None] | None = None


def _breakdown_aggregation(evaluated_at: datetime) -> dict:
    def terms(field, size):
        return {"terms": {"field": field, "size": size, "shard_size": BREAKDOWN_SHARD_SIZE}}

    per_name = {
        field: terms(field, len(FIELDS[field].values) or BREAKDOWN_VALUES)
        for field in BREAKDOWN_FIELDS
    }
    per_name["statuses"] = {"filters": {"filters": _status_predicates(evaluated_at)}}
    per_name["oldest"] = {"min": {"field": "last_received_at"}}
    per_name["newest"] = {"max": {"field": "last_received_at"}}
    return {**terms("name", BREAKDOWN_NAMES), "aggs": per_name}


def _listed(aggregation) -> dict[str, int] | None:
    """The buckets of an exact terms aggregation, or None when they may be incomplete."""
    buckets = aggregation.get("buckets") if isinstance(aggregation, dict) else None
    if not isinstance(buckets, list) or aggregation.get("doc_count_error_upper_bound") != 0:
        return None
    listed = {}
    for bucket in buckets:
        key, count = bucket.get("key"), bucket.get("doc_count")
        if not isinstance(key, str) or type(count) is not int or count < 1:
            raise unavailable("name_breakdown_incomplete")
        listed[key] = count
    return listed


def _time(value) -> str | None:
    if value is None:
        return None
    return (datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=round(value))).isoformat()


def _names(result, total: int) -> NameBreakdown | None:
    aggregation = result.get("aggregations", {}).get("names")
    listed = _listed(aggregation)
    if listed is None:
        return None
    names = []
    for bucket in aggregation["buckets"]:
        values, other = {}, {}
        for field in BREAKDOWN_FIELDS:
            found = _listed(bucket.get(field))
            if found is None:
                return None
            values[field] = found
            if rest := bucket["doc_count"] - sum(found.values()):
                other[field] = rest
        statuses = {}
        for status, counted in (bucket.get("statuses", {}).get("buckets") or {}).items():
            count = counted.get("doc_count") if isinstance(counted, dict) else None
            if type(count) is not int or count < 0:
                raise unavailable("name_breakdown_incomplete")
            if count:
                statuses[status] = count
        oldest, newest = bucket.get("oldest", {}), bucket.get("newest", {})
        names.append(
            NameCount(
                bucket["key"],
                bucket["doc_count"],
                values,
                other,
                statuses,
                _time(oldest.get("value")),
                _time(newest.get("value")),
            )
        )
    return NameBreakdown(names, total - sum(listed.values()))


def _owners(result) -> dict[str, int] | None:
    """Active incident ID -> matching alerts from an exact ``incidents`` aggregation,
    or None when more than MAX_INCIDENTS incidents match."""
    terms = result.get("aggregations", {}).get("incidents", {})
    buckets = terms.get("buckets")
    if not isinstance(buckets, list):
        raise unavailable("incident_count_incomplete")
    if len(buckets) > MAX_INCIDENTS or terms.get("sum_other_doc_count", 0) != 0:
        return None
    if terms.get("doc_count_error_upper_bound", 0) != 0:
        raise unavailable("incident_count_incomplete")
    owners = {}
    for bucket in buckets:
        key, count = bucket.get("key"), bucket.get("doc_count")
        if not isinstance(key, str) or type(count) is not int or count < 1:
            raise unavailable("incident_count_incomplete")
        owners[key] = count
    return owners


class CountReader:
    """Caller supplies current authorization/configuration revalidation from PG.

    All-or-unavailable is deliberate: an incomplete subsearch never becomes zero
    or a successful count. No completed observations are cached.
    """

    def __init__(self, client, index: str):
        self.client, self.index = client, index

    def read(
        self,
        expressions: dict[str, CompiledExpression | CountQuery],
        tenant_id: str,
        *,
        evaluated_at: datetime,
        before: CountState,
        revalidate: Callable[[], CountState],
        deadline: float | None = None,
    ) -> CountBatch:
        deadline = deadline if deadline is not None else time.monotonic() + 10
        if len(expressions) > 24:
            raise AppError("invalid_count_batch", "At most 24 queries are allowed.", 422)
        if not before.verified_at or before.index_epoch == "uninitialized":
            raise unavailable("search_not_verified")
        pits: set[str] = set()

        def remaining():
            value = deadline - time.monotonic()
            if value <= 0.05:
                raise unavailable("count_deadline")
            return value

        def client():
            return self.client.options(request_timeout=min(5.0, remaining()), max_retries=0)

        try:
            # Identical query/profile contexts, even distinct preset IDs, need
            # one ES subsearch; every output key still receives its own result.
            unique, positions = {}, {}
            for key, item in expressions.items():
                query = item if isinstance(item, CountQuery) else CountQuery(item)
                context = (
                    PROFILE,
                    query.expression.source,
                    tuple(query_tokens(query.q)),
                    query.include_suppressed,
                    query.incidents,
                    query.names,
                )
                if context not in unique:
                    unique[context] = query
                positions[key] = list(unique).index(context)
            totals = []
            # False for a query without incidents; None for too many incidents.
            owners: list[dict[str, int] | None | bool] = []
            # False for a query without a name breakdown; None for an inexact one.
            breakdowns: list[NameBreakdown | None | bool] = []
            changes = []
            if unique:
                opened = client().open_point_in_time(
                    index=self.index,
                    keep_alive="30s",
                    allow_partial_search_results=False,
                )
                if isinstance(opened.get("id"), str):
                    pits.add(opened["id"])
                assert_complete(opened)
                if not pits:
                    raise unavailable("search_snapshot_unavailable")
                pit = opened["id"]
                searches = []
                for query in unique.values():
                    scoped = query.expression.scoped_query(
                        tenant_id, evaluated_at, include_suppressed=query.include_suppressed
                    )
                    tokens = [{"term": {"search_tokens": term}} for term in query_tokens(query.q)]
                    scoped["bool"]["filter"].extend(tokens)
                    # The next dismissal end among matching rows, hidden ones included,
                    # so a count view can refresh when an alert returns (REV-49).
                    changing = query.expression.scoped_query(
                        tenant_id, evaluated_at, include_suppressed=True
                    )
                    changing["bool"]["filter"].extend(
                        [*tokens, {"range": {"dismissed_until": {"gt": epoch_us(evaluated_at)}}}]
                    )
                    aggs = {}
                    if query.names:
                        aggs["names"] = _breakdown_aggregation(evaluated_at)
                    if query.incidents:
                        # Every distinct owner, exactly: one more bucket than allowed
                        # reveals an overflow, and shard_size equal to size keeps each
                        # shard's list complete up to that bound.
                        aggs["incidents"] = {
                            "terms": {
                                "field": "active_incident_id",
                                "size": MAX_INCIDENTS + 1,
                                "shard_size": MAX_INCIDENTS + 1,
                            }
                        }
                    searches.extend(
                        [
                            {"allow_partial_search_results": False},
                            {
                                "pit": {"id": pit, "keep_alive": "30s"},
                                "size": 0,
                                "track_total_hits": True,
                                "timeout": f"{max(1, int(remaining() * 1000))}ms",
                                "query": scoped,
                                "aggs": {
                                    **aggs,
                                    "next_change": {
                                        "global": {},
                                        "aggs": {
                                            "scoped": {
                                                "filter": changing,
                                                "aggs": {
                                                    "at": {"min": {"field": "dismissed_until"}}
                                                },
                                            }
                                        },
                                    },
                                },
                            },
                        ]
                    )
                response = client().msearch(searches=searches)
                responses = response.get("responses", [])
                # Collect every replacement context before checking any result,
                # so a failure in the first sibling cannot leak later contexts.
                for result in responses:
                    if isinstance(result.get("pit_id"), str):
                        pits.add(result["pit_id"])
                if len(responses) != len(unique):
                    raise unavailable("count_incomplete")
                for query, result in zip(unique.values(), responses):
                    if "error" in result or result.get("status", 200) >= 400:
                        raise unavailable("count_search_failed")
                    assert_complete(result)
                    shards = result.get("_shards", {})
                    if (
                        result.get("timed_out") is not False
                        or type(shards.get("total")) is not int
                        or shards["total"] < 0
                        or shards.get("successful") != shards["total"]
                        or shards.get("failed") != 0
                    ):
                        raise unavailable("count_incomplete")
                    total = result.get("hits", {}).get("total", {})
                    if (
                        total.get("relation") != "eq"
                        or type(total.get("value")) is not int
                        or total["value"] < 0
                    ):
                        raise unavailable("search_total_inexact")
                    totals.append(total["value"])
                    owners.append(_owners(result) if query.incidents else False)
                    breakdowns.append(_names(result, total["value"]) if query.names else False)
                    at = (
                        result.get("aggregations", {})
                        .get("next_change", {})
                        .get("scoped", {})
                        .get("at", {})
                        .get("value")
                    )
                    if at is not None:
                        changes.append(int(round(at)))
            remaining()
            observed = revalidate()
            if before.consistency() != observed.consistency():
                raise AppError(
                    "count_snapshot_changed", "Count context changed; retry from fresh state.", 409
                )
            remaining()
            return CountBatch(
                str(uuid4()),
                {key: totals[pos] for key, pos in positions.items()},
                evaluated_at.isoformat(),
                asdict(before),
                asdict(observed),
                before.searchable_seq < observed.committed_seq,
                before.maintenance_pending,
                (
                    datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=min(changes))
                ).isoformat()
                if changes
                else None,
                {key: owners[pos] for key, pos in positions.items() if owners[pos] is not False},
                names={
                    key: breakdowns[pos]
                    for key, pos in positions.items()
                    if breakdowns[pos] is not False
                }
                or None,
            )
        except AppError:
            raise
        except Exception as exc:
            raise unavailable("count_search_unavailable") from exc
        finally:
            for position, pit in enumerate(sorted(pits)):
                try:
                    timeout = max(
                        0.01, min(0.25, (deadline - time.monotonic()) / (len(pits) - position))
                    )
                    self.client.options(request_timeout=timeout, max_retries=0).close_point_in_time(
                        id=pit
                    )
                except Exception:
                    pass  # Unknown cleanup outcome is bounded by the 30-second PIT lifetime.
