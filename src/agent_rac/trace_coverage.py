"""Telemetry coverage scan: compare an agent's traces with its RAC decisions.

The input is an OpenTelemetry trace export in OTLP JSON: one ``ExportTraceServiceRequest``
object (``{"resourceSpans": [...]}``), or one such object per line, as the OpenTelemetry
Collector file exporter writes. Tool calls are read from three span conventions:

- OpenTelemetry GenAI: ``gen_ai.operation.name == "execute_tool"``
- OpenTelemetry MCP: ``mcp.method.name == "tools/call"``
- OpenInference: ``openinference.span.kind == "TOOL"``

Each tool span is matched to the agent's decision records. A span with no matching
decision is a call that ran without an Agent RAC check: an unguarded path.

What the scan can and cannot say:

- It covers only tool calls the agent's tracing recorded. A call that skips both the
  tracing and Agent RAC appears in neither, so the result is "N of M observed calls were
  checked", never "every tool is covered".
- Matches carry a confidence. ``trace`` means the decision record carries the span's
  trace ID. ``resource`` means same agent, inside the span's time window, and the
  decision's resource names this tool or one of its arguments. ``time`` means same agent
  and inside the time window only; each decision can back at most one ``time`` match, so
  two concurrent calls cannot both claim the same check.
- The trace file comes from the agent's side and is untrusted. The scan only reads it and
  reports. Nothing here approves, revokes or proposes anything; the UI offers those as
  separate actions that go through the normal human approval flow.
- Traces are parsed in memory and never written to the permission graph or the log.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import json
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import BaseModel, Field

MAX_TRACE_BYTES = 32 * 1024 * 1024
MAX_TOOL_SPANS = 50_000
MAX_NAME_LEN = 256
DEFAULT_SKEW_SECONDS = 2.0
# Decisions are looked for at most this far into a long-running span, so one span with a
# huge duration cannot sweep up every decision in the log.
MAX_MATCH_SPAN = timedelta(minutes=15)
_MAX_EXAMPLES = 5

Convention = Literal["gen_ai", "mcp", "openinference"]
Confidence = Literal["trace", "resource", "time"]
SpanStatus = Literal["unguarded", "allowed", "approval_required", "denied"]


class TraceParseError(ValueError):
    """The upload is not an OTLP JSON trace export."""


class ToolSpan(BaseModel):
    """One tool call read from a trace."""

    trace_id: str | None = None
    span_id: str | None = None
    parent_span_id: str | None = None
    tool_name: str
    agent_name: str | None = None
    service_name: str | None = None
    start: datetime
    end: datetime
    arguments: dict[str, Any] | None = None
    convention: Convention
    error: bool = False


class ParseStats(BaseModel):
    spans_read: int = 0
    tool_spans: int = 0
    nested_tool_spans_dropped: int = 0
    rejected_spans: int = 0
    conventions: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class SpanMatch(BaseModel):
    tool_name: str
    trace_id: str | None
    span_id: str | None
    start: datetime
    end: datetime
    status: SpanStatus
    confidence: Confidence | None = None
    decision_ids: list[str] = Field(default_factory=list)
    span_error: bool = False


class UnguardedTool(BaseModel):
    tool_name: str
    calls: int
    first_seen: datetime
    last_seen: datetime
    example_trace_ids: list[str] = Field(default_factory=list)
    observed_resources: list[str] = Field(default_factory=list)


class DeniedRequest(BaseModel):
    action: str
    resource: str
    calls: int
    tool_names: list[str] = Field(default_factory=list)
    codes: list[str] = Field(default_factory=list)
    example_decision_ids: list[str] = Field(default_factory=list)
    # Calls whose span shows no error: the tool may have run despite the refusal
    # (shadow mode, or a refusal the caller ignored).
    ran_without_error: int = 0


class UnusedGrant(BaseModel):
    grant_id: str
    action: str
    resource: str
    execution_mode: str | None = None


class CoverageSummary(BaseModel):
    agent_id: str
    window_start: datetime | None = None
    window_end: datetime | None = None
    observed_calls: int = 0
    checked_calls: int = 0
    unguarded_calls: int = 0
    other_agent_calls: int = 0
    untagged_calls: int = 0
    checked_by_confidence: dict[str, int] = Field(default_factory=dict)
    decisions_in_window: int = 0


class CoverageReport(BaseModel):
    summary: CoverageSummary
    parse: ParseStats
    unguarded: list[UnguardedTool] = Field(default_factory=list)
    denied: list[DeniedRequest] = Field(default_factory=list)
    unused_grants: list[UnusedGrant] = Field(default_factory=list)
    spans: list[SpanMatch] = Field(default_factory=list)
    caveats: list[str] = Field(default_factory=list)


# ── OTLP JSON parsing ──────────────────────────────────────────────────────


def _any_value(v: Any) -> Any:
    """Decode an OTLP JSON ``AnyValue``."""
    if not isinstance(v, Mapping):
        return v
    if "stringValue" in v:
        return v["stringValue"]
    if "boolValue" in v:
        return bool(v["boolValue"])
    if "intValue" in v:
        try:
            return int(v["intValue"])
        except (TypeError, ValueError):
            return None
    if "doubleValue" in v:
        try:
            return float(v["doubleValue"])
        except (TypeError, ValueError):
            return None
    if "arrayValue" in v:
        vals = (v.get("arrayValue") or {}).get("values") or []
        return [_any_value(x) for x in vals] if isinstance(vals, list) else []
    if "kvlistValue" in v:
        return _attrs((v.get("kvlistValue") or {}).get("values"))
    if "bytesValue" in v:
        return v["bytesValue"]
    return None


def _attrs(raw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if not isinstance(raw, list):
        return out
    for kv in raw:
        if isinstance(kv, Mapping) and isinstance(kv.get("key"), str):
            out[kv["key"]] = _any_value(kv.get("value"))
    return out


def _norm_id(raw: Any, nbytes: int) -> str | None:
    """Return a lowercase hex trace/span ID, accepting hex or base64 encodings."""
    if not isinstance(raw, str) or not raw:
        return None
    s = raw.strip()
    if len(s) == nbytes * 2:
        try:
            int(s, 16)
        except ValueError:
            pass
        else:
            low = s.lower()
            return None if set(low) == {"0"} else low
    try:
        b = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(b) != nbytes or not any(b):
        return None
    return b.hex()


def _nanos(raw: Any) -> datetime | None:
    try:
        n = int(raw)
        if n <= 0:
            return None
        return datetime.fromtimestamp(n / 1_000_000_000, tz=UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _clean_name(raw: Any) -> str | None:
    from .mcp_proxy import _has_unsafe_chars

    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or len(s) > MAX_NAME_LEN or _has_unsafe_chars(s):
        return None
    return s


def _parse_arguments(raw: Any) -> dict[str, Any] | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _tool_from_span(name: str, a: Mapping[str, Any]) -> tuple[Convention, Any, Any] | None:
    """Return ``(convention, raw tool name, raw arguments)`` when the span is a tool call."""
    if a.get("gen_ai.operation.name") == "execute_tool":
        tool = a.get("gen_ai.tool.name")
        if tool is None and name.startswith("execute_tool "):
            tool = name[len("execute_tool ") :]
        return "gen_ai", tool, a.get("gen_ai.tool.call.arguments")
    if a.get("mcp.method.name") == "tools/call":
        tool = a.get("gen_ai.tool.name") or a.get("mcp.tool.name")
        if tool is None and name.startswith("tools/call "):
            tool = name[len("tools/call ") :]
        return "mcp", tool, a.get("gen_ai.tool.call.arguments")
    if str(a.get("openinference.span.kind", "")).upper() == "TOOL":
        return "openinference", a.get("tool.name") or name, a.get("input.value")
    return None


def _iter_requests(raw: bytes | str) -> Iterator[Mapping[str, Any]]:
    text = raw.decode("utf-8") if isinstance(raw, bytes | bytearray) else raw
    text = text.strip()
    if not text:
        msg = "The trace file is empty."
        raise TraceParseError(msg)
    try:
        whole = json.loads(text)
    except json.JSONDecodeError:
        whole = None
    if isinstance(whole, Mapping):
        yield whole
        return
    if isinstance(whole, list):
        for item in whole:
            if isinstance(item, Mapping):
                yield item
        return
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            msg = f"Line {lineno} is not JSON ({exc.msg}). Expected an OTLP JSON trace export."
            raise TraceParseError(msg) from None
        if isinstance(obj, Mapping):
            yield obj


def _as_list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


def _as_map(v: Any) -> Mapping[str, Any]:
    return v if isinstance(v, Mapping) else {}


def _is_error_status(sp: Mapping[str, Any]) -> bool:
    code = _as_map(sp.get("status")).get("code")
    return code in (2, "2", "STATUS_CODE_ERROR")


def parse_otlp_traces(raw: bytes | str) -> tuple[list[ToolSpan], ParseStats]:
    """Read tool-call spans from an OTLP JSON trace export.

    A tool span nested under an ancestor tool span with the same tool name (for example
    the MCP client span under the framework's ``execute_tool`` span) is the same call
    seen twice; only the outermost is kept. A nested span for a different tool is a
    separate call and is kept.

    Raises ``TraceParseError`` for anything that is not a readable trace export.
    """
    try:
        return _parse_otlp_traces(raw)
    except TraceParseError:
        raise
    except (RecursionError, TypeError, AttributeError, OverflowError, UnicodeDecodeError) as exc:
        msg = f"The trace file is malformed ({type(exc).__name__})."
        raise TraceParseError(msg) from None


def _parse_otlp_traces(raw: bytes | str) -> tuple[list[ToolSpan], ParseStats]:
    if len(raw) > MAX_TRACE_BYTES:
        msg = f"Trace file is larger than {MAX_TRACE_BYTES // (1024 * 1024)} MiB."
        raise TraceParseError(msg)

    stats = ParseStats()
    found_resource_spans = False
    # (trace_id, span_id) -> (parent_span_id, attrs) for every span, to walk ancestors
    parents: dict[tuple[str, str], tuple[str | None, dict[str, Any]]] = {}
    tools: list[ToolSpan] = []
    conventions: set[str] = set()

    for req in _iter_requests(raw):
        rs_list = req.get("resourceSpans")
        if not isinstance(rs_list, list):
            continue
        found_resource_spans = True
        for rs in rs_list:
            if not isinstance(rs, Mapping):
                continue
            res_attrs = _attrs(_as_map(rs.get("resource")).get("attributes"))
            service = _clean_name(res_attrs.get("service.name"))
            scopes = _as_list(rs.get("scopeSpans")) or _as_list(
                rs.get("instrumentationLibrarySpans")
            )
            for ss in scopes:
                if not isinstance(ss, Mapping):
                    continue
                for sp in _as_list(ss.get("spans")):
                    if not isinstance(sp, Mapping):
                        continue
                    stats.spans_read += 1
                    a = _attrs(sp.get("attributes"))
                    tid = _norm_id(sp.get("traceId"), 16)
                    sid = _norm_id(sp.get("spanId"), 8)
                    pid = _norm_id(sp.get("parentSpanId"), 8)
                    if tid and sid:
                        parents[(tid, sid)] = (pid, a)
                    name = sp.get("name") if isinstance(sp.get("name"), str) else ""
                    hit = _tool_from_span(name, a)
                    if hit is None:
                        continue
                    conv, raw_tool, raw_args = hit
                    tool = _clean_name(raw_tool)
                    start = _nanos(sp.get("startTimeUnixNano"))
                    end = _nanos(sp.get("endTimeUnixNano")) or start
                    if tool is None or start is None or end is None:
                        stats.rejected_spans += 1
                        continue
                    if len(tools) >= MAX_TOOL_SPANS:
                        stats.warnings.append(
                            f"Stopped after {MAX_TOOL_SPANS} tool calls; the rest were not read."
                        )
                        break
                    conventions.add(conv)
                    tools.append(
                        ToolSpan(
                            trace_id=tid,
                            span_id=sid,
                            parent_span_id=pid,
                            tool_name=tool,
                            agent_name=_clean_name(
                                a.get("gen_ai.agent.name") or a.get("gen_ai.agent.id")
                            ),
                            service_name=service,
                            start=start,
                            end=max(start, end),
                            arguments=_parse_arguments(raw_args),
                            convention=conv,
                            error=_is_error_status(sp),
                        )
                    )

    if not found_resource_spans:
        msg = (
            "No 'resourceSpans' found. Upload an OpenTelemetry trace export in OTLP JSON "
            "(for example from the Collector file exporter)."
        )
        raise TraceParseError(msg)

    tool_names = {(t.trace_id, t.span_id): t.tool_name for t in tools if t.trace_id and t.span_id}
    kept: list[ToolSpan] = []
    for t in tools:
        nested = False
        agent = t.agent_name
        if t.trace_id and t.parent_span_id:
            seen: set[str] = set()
            cur = t.parent_span_id
            while cur and cur not in seen:
                seen.add(cur)
                if tool_names.get((t.trace_id, cur)) == t.tool_name:
                    nested = True
                    break
                entry = parents.get((t.trace_id, cur))
                if entry is None:
                    break
                if agent is None:
                    agent = _clean_name(
                        entry[1].get("gen_ai.agent.name") or entry[1].get("gen_ai.agent.id")
                    )
                cur = entry[0]
        if nested:
            stats.nested_tool_spans_dropped += 1
            continue
        if agent is not None and agent != t.agent_name:
            t = t.model_copy(update={"agent_name": agent})
        kept.append(t)

    stats.tool_spans = len(kept)
    stats.conventions = sorted(conventions)
    if stats.spans_read and not kept:
        stats.warnings.append(
            "No tool-call spans found. The scan reads GenAI 'execute_tool', MCP "
            "'tools/call' and OpenInference 'TOOL' spans."
        )
    kept.sort(key=lambda s: s.start)
    return kept, stats


# ── Matching ───────────────────────────────────────────────────────────────


def _agent_key(name: str) -> str:
    """Loose form of an agent name: ``Research Bot``, ``research_bot`` and
    ``agent:research-bot`` all compare equal."""
    s = name.strip().lower()
    s = s.removeprefix("agent:")
    return re.sub(r"[\s_]+", "-", s).strip("-")


def _norm_subject(s: str) -> str:
    s = s.strip()
    return s if ":" in s else f"agent:{s}"


def _parse_ts(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _span_resources(span: ToolSpan) -> set[str]:
    """Resources this tool call could have been checked against."""
    out = {f"mcp/{span.tool_name}"}
    if span.arguments:
        from .integrations.frameworks import _derive_all_tool_action_resources

        try:
            pairs = _derive_all_tool_action_resources(span.tool_name, (), span.arguments)
        except Exception:  # noqa: BLE001 - untrusted arguments; fall back to the name alone
            pairs = []
        out.update(r for _a, r in pairs)
    return out


def _resource_names_tool(resource: str, span: ToolSpan, derived: set[str]) -> bool:
    if resource in derived:
        return True
    tail = resource.rsplit("/", 1)[-1]
    return tail == span.tool_name


def _status_for(decisions: Iterable[Mapping[str, Any]]) -> SpanStatus:
    outcomes = {d.get("decision") for d in decisions}
    if "deny" in outcomes:
        return "denied"
    if "approval_required" in outcomes:
        return "approval_required"
    return "allowed"


def analyze_coverage(
    spans: list[ToolSpan],
    decisions: list[Mapping[str, Any]],
    *,
    agent_id: str,
    approved_grants: Iterable[Any] = (),
    parse_stats: ParseStats | None = None,
    skew_seconds: float = DEFAULT_SKEW_SECONDS,
) -> CoverageReport:
    """Match tool spans to *agent_id*'s decision records and list the gaps."""
    agent = _norm_subject(agent_id)
    key = _agent_key(agent)
    skew = timedelta(seconds=max(0.0, float(skew_seconds)))

    mine: list[ToolSpan] = []
    other = 0
    untagged = 0
    for s in spans:
        if s.agent_name is None:
            untagged += 1
            mine.append(s)
        elif _agent_key(s.agent_name) == key:
            mine.append(s)
        else:
            other += 1

    summary = CoverageSummary(agent_id=agent, other_agent_calls=other, untagged_calls=untagged)
    report = CoverageReport(summary=summary, parse=parse_stats or ParseStats())

    if not mine:
        report.caveats.append("No tool calls for this agent were found in the trace file.")
        return report

    w_start = min(s.start for s in mine) - skew
    w_end = max(min(s.end, s.start + MAX_MATCH_SPAN) for s in mine) + skew
    summary.window_start = w_start
    summary.window_end = w_end

    recs: list[tuple[datetime, Mapping[str, Any]]] = []
    for r in decisions:
        if r.get("record_type", "decision") != "decision":
            continue
        if _norm_subject(str(r.get("agent_id") or "")) != agent:
            continue
        ts = _parse_ts(r.get("timestamp"))
        if ts is None or ts < w_start or ts > w_end:
            continue
        recs.append((ts, r))
    recs.sort(key=lambda x: x[0])
    rec_times = [ts for ts, _r in recs]
    summary.decisions_in_window = len(recs)

    # Every decision backs at most one call, so a guarded call can never vouch for a
    # retry or a parallel call of the same tool. Within a tier, each decision goes to the
    # nearest eligible call (by start time).
    n = len(mine)
    owned: list[list[int]] = [[] for _ in range(n)]
    conf_of: list[Confidence | None] = [None] * n
    taken: set[int] = set()

    def _window(s: ToolSpan, *, start_only: bool) -> range:
        lo = s.start - skew
        hi = (s.start if start_only else min(s.end, s.start + MAX_MATCH_SPAN)) + skew
        return range(bisect.bisect_left(rec_times, lo), bisect.bisect_right(rec_times, hi))

    def _tier(conf: Confidence, test: Any, *, start_only: bool, one_each: bool) -> None:
        pairs: list[tuple[float, int, int]] = []
        for si, s in enumerate(mine):
            if conf_of[si] is not None:
                continue
            for di in _window(s, start_only=start_only):
                if di not in taken and test(s, recs[di][1]):
                    pairs.append((abs((recs[di][0] - s.start).total_seconds()), si, di))
        pairs.sort()
        filled: set[int] = set()
        for _dist, si, di in pairs:
            if di in taken or (one_each and si in filled):
                continue
            taken.add(di)
            filled.add(si)
            owned[si].append(di)
        for si in filled:
            conf_of[si] = conf

    def _by_trace(s: ToolSpan, r: Mapping[str, Any]) -> bool:
        return bool(s.trace_id) and r.get("trace_id") == s.trace_id

    derived_cache: dict[int, set[str]] = {}

    def _by_resource(s: ToolSpan, r: Mapping[str, Any]) -> bool:
        d = derived_cache.get(id(s))
        if d is None:
            d = derived_cache[id(s)] = _span_resources(s)
        return _resource_names_tool(str(r.get("resource") or ""), s, d)

    _tier("trace", _by_trace, start_only=False, one_each=False)
    _tier("resource", _by_resource, start_only=False, one_each=False)
    # Time only: a check happens as the call starts, so look only around the start.
    _tier("time", lambda _s, _r: True, start_only=True, one_each=True)

    results: list[tuple[ToolSpan, Confidence | None, list[int]]] = [
        (mine[i], conf_of[i], sorted(owned[i])) for i in range(n)
    ]

    by_conf: dict[str, int] = {}
    unguarded: dict[str, UnguardedTool] = {}
    denied: dict[tuple[str, str], DeniedRequest] = {}

    for s, conf, idxs in results:
        matched = [recs[i][1] for i in idxs]
        if conf is None:
            status: SpanStatus = "unguarded"
            u = unguarded.get(s.tool_name)
            if u is None:
                u = unguarded[s.tool_name] = UnguardedTool(
                    tool_name=s.tool_name, calls=0, first_seen=s.start, last_seen=s.start
                )
            u.calls += 1
            u.first_seen = min(u.first_seen, s.start)
            u.last_seen = max(u.last_seen, s.start)
            if (
                s.trace_id
                and s.trace_id not in u.example_trace_ids
                and len(u.example_trace_ids) < _MAX_EXAMPLES
            ):
                u.example_trace_ids.append(s.trace_id)
            for res in sorted(_span_resources(s) - {f"mcp/{s.tool_name}"}):
                if res not in u.observed_resources and len(u.observed_resources) < _MAX_EXAMPLES:
                    u.observed_resources.append(res)
        else:
            status = _status_for(matched)
            by_conf[conf] = by_conf.get(conf, 0) + 1
            counted: set[tuple[str, str]] = set()  # one call counts once per request
            for d in matched:
                if d.get("decision") != "deny":
                    continue
                key = (str(d.get("action") or ""), str(d.get("resource") or ""))
                dr = denied.get(key)
                if dr is None:
                    dr = denied[key] = DeniedRequest(action=key[0], resource=key[1], calls=0)
                if key not in counted:
                    counted.add(key)
                    dr.calls += 1
                    if not s.error:
                        dr.ran_without_error += 1
                if s.tool_name not in dr.tool_names:
                    dr.tool_names.append(s.tool_name)
                if d.get("rule"):
                    codes = [d["rule"]]
                else:
                    codes = [
                        c.get("code")
                        for c in d.get("candidates") or []
                        if c.get("code") != "MATCHED"
                    ]
                for c in codes:
                    if c and c not in dr.codes:
                        dr.codes.append(c)
                did = d.get("decision_id")
                if did and len(dr.example_decision_ids) < _MAX_EXAMPLES:
                    dr.example_decision_ids.append(did)
        report.spans.append(
            SpanMatch(
                tool_name=s.tool_name,
                trace_id=s.trace_id,
                span_id=s.span_id,
                start=s.start,
                end=s.end,
                status=status,
                confidence=conf,
                decision_ids=[str(m.get("decision_id")) for m in matched if m.get("decision_id")],
                span_error=s.error,
            )
        )

    summary.observed_calls = len(mine)
    summary.unguarded_calls = sum(u.calls for u in unguarded.values())
    summary.checked_calls = summary.observed_calls - summary.unguarded_calls
    summary.checked_by_confidence = by_conf
    report.unguarded = sorted(unguarded.values(), key=lambda u: (-u.calls, u.tool_name))
    report.denied = sorted(denied.values(), key=lambda d: (-d.calls, d.resource))

    # Approved grants that no decision in the window used.
    used: set[str] = set()
    for _ts, r in recs:
        used.update(str(g) for g in r.get("matched_grants") or [])
        for sd in r.get("subjects") or []:
            if isinstance(sd, Mapping):
                used.update(str(g) for g in sd.get("matched_grants") or [])
    for g in approved_grants:
        if getattr(g, "grant_id", None) in used:
            continue
        ef = getattr(g, "effective_from", None)
        eu = getattr(g, "effective_until", None)
        if ef is not None and ef > w_end:
            continue
        if eu is not None and eu < w_start:
            continue
        mode = getattr(g, "execution_mode", None)
        report.unused_grants.append(
            UnusedGrant(
                grant_id=g.grant_id,
                action=g.action,
                resource=g.resource,
                execution_mode=getattr(mode, "value", mode),
            )
        )

    report.caveats.append(
        "Only tool calls recorded in the trace are counted. A call that skips both the "
        "agent's tracing and Agent RAC is invisible to this scan."
    )
    if by_conf.get("time"):
        report.caveats.append(
            f"{by_conf['time']} call(s) were matched by time only. Treat these as likely, "
            "not proven: check them if the agent runs tools in parallel."
        )
    if untagged and untagged < len(mine):
        report.caveats.append(
            f"{untagged} call(s) carry no agent name and were counted as this agent's. "
            "If the file holds several agents, tag their spans with gen_ai.agent.name."
        )
    ran = sum(d.ran_without_error for d in report.denied)
    if ran:
        report.caveats.append(
            f"{ran} denied call(s) show no error in the trace: the tool may have run anyway "
            "(shadow mode, or the refusal was not enforced). Check those first."
        )
    if report.unused_grants:
        report.caveats.append(
            "Unused grants are only meaningful if the trace file is complete for this "
            "window. If the traces were sampled, a used grant can look unused."
        )
    return report


def scan_traces(
    raw: bytes | str,
    decisions: list[Mapping[str, Any]],
    *,
    agent_id: str,
    approved_grants: Iterable[Any] = (),
    skew_seconds: float = DEFAULT_SKEW_SECONDS,
) -> CoverageReport:
    """Parse *raw* and run :func:`analyze_coverage` in one step."""
    spans, stats = parse_otlp_traces(raw)
    return analyze_coverage(
        spans,
        decisions,
        agent_id=agent_id,
        approved_grants=approved_grants,
        parse_stats=stats,
        skew_seconds=skew_seconds,
    )


class UnguardedSequenceGap(BaseModel):
    """An untrusted OTel tool span that has no matching trusted ActivityStep in the archived run."""

    tool_name: str
    span_id: str | None = None
    trace_id: str | None = None
    start: datetime
    after_step_seq: int | None = None
    before_step_seq: int | None = None
    observed_resources: list[str] = Field(default_factory=list)


class TaintBypassFinding(BaseModel):
    """An unguarded sensitive read in the agent trace occurring before an allowed egress step."""

    unguarded_tool: str
    unguarded_span_id: str | None = None
    subsequent_egress_step_seq: int
    subsequent_egress_resource: str
    reason: str


class RunTraceReconciliation(BaseModel):
    """Reconciliation of untrusted OTel tool spans against a trusted ``ArchivedRun``."""

    run_id: str
    agent_id: str
    trace_id: str | None = None
    trusted_step_count: int = 0
    trace_span_count: int = 0
    matched_span_count: int = 0
    unguarded_gaps: list[UnguardedSequenceGap] = Field(default_factory=list)
    taint_bypasses: list[TaintBypassFinding] = Field(default_factory=list)


_SENSITIVE_SPAN_HINTS = ("secret", "cred", "password", "token", "key", "pii", "ssn", "customer", "order", "sql", "db")


def reconcile_trace_with_archived_run(
    spans: Sequence[ToolSpan],
    archived_run: Any,
    *,
    skew_seconds: float = DEFAULT_SKEW_SECONDS,
) -> RunTraceReconciliation:
    """Reconcile untrusted OTel ``ToolSpan``s against a trusted ``ArchivedRun`` DAG.

    Flags:
    - Unguarded tool spans with their exact sequence position between trusted steps.
    - Potential taint bypasses where an unguarded sensitive tool/resource span
      occurred before an allowed external egress step in the archived run.
    """
    from .invariants import _is_external_egress_resource

    steps = sorted(archived_run.steps, key=lambda s: s.seq)
    skew = timedelta(seconds=skew_seconds)

    # Filter spans to this trace_id when archived_run carries one.
    relevant_spans = [
        sp
        for sp in spans
        if archived_run.trace_id is None
        or sp.trace_id is None
        or sp.trace_id == archived_run.trace_id
    ]
    relevant_spans.sort(key=lambda sp: sp.start)

    used_step_seqs: set[int] = set()
    matched = 0
    gaps: list[UnguardedSequenceGap] = []

    for sp in relevant_spans:
        sp_start = sp.start if sp.start.tzinfo else sp.start.replace(tzinfo=UTC)
        sp_end = sp.end if sp.end.tzinfo else sp.end.replace(tzinfo=UTC)
        best_step = None
        for st in steps:
            if st.seq in used_step_seqs:
                continue
            st_ts = st.timestamp if st.timestamp.tzinfo else st.timestamp.replace(tzinfo=UTC)
            if (sp_start - skew) <= st_ts <= (sp_end + skew):
                if sp.tool_name.lower() in st.resource.lower() or st.resource.lower().endswith(
                    f"/{sp.tool_name.lower()}"
                ):
                    best_step = st
                    break
        if best_step is None:
            for st in steps:
                if st.seq in used_step_seqs:
                    continue
                st_ts = st.timestamp if st.timestamp.tzinfo else st.timestamp.replace(tzinfo=UTC)
                if (sp_start - skew) <= st_ts <= (sp_end + skew):
                    best_step = st
                    break

        if best_step is not None:
            used_step_seqs.add(best_step.seq)
            matched += 1
            continue

        after_seq = None
        before_seq = None
        for st in steps:
            st_ts = st.timestamp if st.timestamp.tzinfo else st.timestamp.replace(tzinfo=UTC)
            if st_ts <= sp_start:
                after_seq = st.seq
            elif before_seq is None:
                before_seq = st.seq
        obs_res = list(_resources_in_arguments(sp.arguments)) if sp.arguments else []
        gaps.append(
            UnguardedSequenceGap(
                tool_name=sp.tool_name,
                span_id=sp.span_id,
                trace_id=sp.trace_id,
                start=sp_start,
                after_step_seq=after_seq,
                before_step_seq=before_seq,
                observed_resources=obs_res,
            )
        )

    # Detect potential taint bypasses: unguarded sensitive span before an allowed egress step
    bypasses: list[TaintBypassFinding] = []
    egress_steps = [
        st for st in steps if st.outcome == "success" and _is_external_egress_resource(st.resource)
    ]
    for gap in gaps:
        hint_blob = " ".join([gap.tool_name.lower(), *(r.lower() for r in gap.observed_resources)])
        if not any(h in hint_blob for h in _SENSITIVE_SPAN_HINTS):
            continue
        for eg in egress_steps:
            eg_ts = eg.timestamp if eg.timestamp.tzinfo else eg.timestamp.replace(tzinfo=UTC)
            if gap.start <= eg_ts:
                bypasses.append(
                    TaintBypassFinding(
                        unguarded_tool=gap.tool_name,
                        unguarded_span_id=gap.span_id,
                        subsequent_egress_step_seq=eg.seq,
                        subsequent_egress_resource=eg.resource,
                        reason=(
                            f"Unguarded sensitive span {gap.tool_name!r} occurred before allowed "
                            f"external egress step #{eg.seq} ({eg.resource})"
                        ),
                    )
                )
                break

    return RunTraceReconciliation(
        run_id=archived_run.run_id,
        agent_id=archived_run.agent_id,
        trace_id=archived_run.trace_id,
        trusted_step_count=len(steps),
        trace_span_count=len(relevant_spans),
        matched_span_count=matched,
        unguarded_gaps=gaps,
        taint_bypasses=bypasses,
    )


__all__ = [
    "MAX_TRACE_BYTES",
    "CoverageReport",
    "RunTraceReconciliation",
    "TaintBypassFinding",
    "ToolSpan",
    "TraceParseError",
    "UnguardedSequenceGap",
    "analyze_coverage",
    "parse_otlp_traces",
    "reconcile_trace_with_archived_run",
    "scan_traces",
]
