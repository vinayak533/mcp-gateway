"""OpenTelemetry traces and metrics (optional: ``pip install 'mcp-gateway-guard[otel]'``).

Off by default. With ``telemetry.otel.enabled: true`` the gateway exports over
OTLP/HTTP to ``telemetry.otel.endpoint`` (or wherever the standard
``OTEL_EXPORTER_OTLP_*`` variables point):

Traces
    ``mcp_gateway_guard.search_tools`` and ``mcp_gateway_guard.call_tool`` per
    request, with child spans ``mcp_gateway_guard.policy``,
    ``mcp_gateway_guard.approval`` and ``mcp_gateway_guard.downstream.call``. The
    MCP SDK (which depends on ``opentelemetry-api``) adds its own spans and carries
    W3C trace context in ``_meta``: an agent that sends a ``traceparent`` gets
    the gateway's spans in its trace, and downstream servers get the gateway's.
Metrics
    ``mcp_gateway_guard.tool_calls`` and ``mcp_gateway_guard.tool_call.duration``
    by server, decision and status; ``mcp_gateway_guard.searches`` and
    ``mcp_gateway_guard.search.duration`` by mode; and
    gauges read from the live status: gateway health, each downstream
    server's state, failures in a row and restarts, pending approvals.

What is never exported: tool arguments, results, approval answers or any
configured secret. Attributes are the tool name, server, decision, status,
rule, check and correlation id, the same fields as the audit entry's header,
so a trace and an audit entry can be matched by
``mcp_gateway_guard.correlation_id``.

Without the extra (or with it disabled) every method here is a cheap no-op,
using the no-op tracer and meter of ``opentelemetry-api``.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from opentelemetry import metrics as otel_metrics
from opentelemetry import trace
from opentelemetry.trace import Span, SpanKind, Status, StatusCode

from mcp_gateway import __version__
from mcp_gateway.logging_setup import RUN_ID, set_trace_id_source

if TYPE_CHECKING:
    from opentelemetry.sdk.metrics.export import MetricReader
    from opentelemetry.sdk.trace.export import SpanExporter

    from mcp_gateway.config import OtelSettings

log = logging.getLogger(__name__)

Snapshot = Callable[[], Mapping[str, Any]]
"""Returns the gateway's live status (:meth:`Gateway.status`)."""

HEALTH_STATES = ("starting", "healthy", "degraded", "unhealthy", "draining")
SERVER_STATES = ("starting", "ready", "backoff", "failed", "stopped")
# Statuses that mean something broke (a denial is the gateway working, not an error).
FAILURE_STATUSES = frozenset(
    {"internal_error", "downstream_error", "timeout", "unavailable", "audit_unavailable"}
)
EXPORT_TIMEOUT_SECONDS = 5


class Telemetry:
    """The gateway's tracer and meter; a no-op unless OpenTelemetry is enabled."""

    def __init__(
        self,
        settings: OtelSettings | None = None,
        *,
        span_exporter: SpanExporter | None = None,
        metric_reader: MetricReader | None = None,
        set_global: bool = True,
    ) -> None:
        """``span_exporter`` / ``metric_reader`` replace the OTLP exporters (tests).
        ``set_global`` also makes these the process-wide providers, so the MCP SDK's
        own spans are exported too; tests turn it off."""
        self.enabled = bool(settings is not None and settings.enabled)
        self._shutdown: list[Callable[[], Any]] = []
        self._snapshot: Snapshot | None = None
        if not self.enabled or settings is None:
            self.tracer: trace.Tracer = trace.NoOpTracer()
            self.meter: otel_metrics.Meter = otel_metrics.NoOpMeter("mcp-gateway-guard")
        else:
            self.tracer, self.meter = self._providers(
                settings, span_exporter, metric_reader, set_global
            )
            set_trace_id_source(current_trace_ids)
        self._calls = self.meter.create_counter(
            "mcp_gateway_guard.tool_calls",
            unit="{call}",
            description="call_tool requests, by outcome",
        )
        self._call_duration = self.meter.create_histogram(
            "mcp_gateway_guard.tool_call.duration",
            unit="s",
            description="call_tool time in the gateway",
        )
        self._searches = self.meter.create_counter(
            "mcp_gateway_guard.searches", unit="{search}", description="search_tools requests"
        )
        self._search_duration = self.meter.create_histogram(
            "mcp_gateway_guard.search.duration", unit="s", description="search_tools time"
        )

    # -- setup -------------------------------------------------------------- #
    def _providers(
        self,
        settings: OtelSettings,
        span_exporter: SpanExporter | None,
        metric_reader: MetricReader | None,
        set_global: bool,
    ) -> tuple[trace.Tracer, otel_metrics.Meter]:
        # The SDK is the optional extra: imported only when telemetry is on.
        from opentelemetry.sdk.metrics import MeterProvider  # noqa: PLC0415
        from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader  # noqa: PLC0415
        from opentelemetry.sdk.resources import Resource  # noqa: PLC0415
        from opentelemetry.sdk.trace import TracerProvider  # noqa: PLC0415
        from opentelemetry.sdk.trace.export import (  # noqa: PLC0415
            BatchSpanProcessor,
            SimpleSpanProcessor,
        )

        resource = Resource.create(
            {
                "service.name": settings.service_name,
                "service.version": __version__,
                "service.instance.id": RUN_ID,
            }
        )
        base = str(settings.endpoint).rstrip("/") if settings.endpoint else None
        tracer_provider = TracerProvider(resource=resource)
        if span_exporter is not None:
            tracer_provider.add_span_processor(SimpleSpanProcessor(span_exporter))
        else:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # noqa: PLC0415
                OTLPSpanExporter,
            )

            exporter = OTLPSpanExporter(
                endpoint=f"{base}/v1/traces" if base else None, timeout=EXPORT_TIMEOUT_SECONDS
            )
            tracer_provider.add_span_processor(BatchSpanProcessor(exporter))
        if metric_reader is None:
            from opentelemetry.exporter.otlp.proto.http.metric_exporter import (  # noqa: PLC0415
                OTLPMetricExporter,
            )

            metric_reader = PeriodicExportingMetricReader(
                OTLPMetricExporter(
                    endpoint=f"{base}/v1/metrics" if base else None,
                    timeout=EXPORT_TIMEOUT_SECONDS,
                ),
                export_interval_millis=settings.metric_interval_seconds * 1000,
            )
        meter_provider = MeterProvider(resource=resource, metric_readers=[metric_reader])
        if set_global:
            trace.set_tracer_provider(tracer_provider)
            otel_metrics.set_meter_provider(meter_provider)
        self._shutdown += [tracer_provider.shutdown, meter_provider.shutdown]
        log.info(
            "telemetry: exporting traces and metrics over OTLP/HTTP to %s",
            base or "the OTEL_EXPORTER_OTLP_* endpoint (default http://localhost:4318)",
        )
        return (
            tracer_provider.get_tracer("mcp-gateway-guard", __version__),
            meter_provider.get_meter("mcp-gateway-guard", __version__),
        )

    def observe(self, snapshot: Snapshot) -> None:
        """Register the gauges that read the live status (once, at startup)."""
        if not self.enabled or self._snapshot is not None:
            return
        self._snapshot = snapshot
        from opentelemetry.metrics import Observation  # noqa: PLC0415

        def health(_options: Any) -> Iterable[Observation]:
            state = snapshot()["health"]["state"]
            return [Observation(int(s == state), {"state": s}) for s in HEALTH_STATES]

        def servers_up(_options: Any) -> Iterable[Observation]:
            return [
                Observation(int(s["state"] == "ready"), {"server": s["name"]})
                for s in snapshot()["servers"]
            ]

        def server_failures(_options: Any) -> Iterable[Observation]:
            return [
                Observation(s["failures"], {"server": s["name"]}) for s in snapshot()["servers"]
            ]

        def restarts(_options: Any) -> Iterable[Observation]:
            return [
                Observation(s["restarts"], {"server": s["name"]}) for s in snapshot()["servers"]
            ]

        def pending(_options: Any) -> Iterable[Observation]:
            return [Observation(snapshot()["pending_approvals"])]

        meter = self.meter
        meter.create_observable_gauge(
            "mcp_gateway_guard.health",
            [health],
            description="1 for the gateway's current health state",
        )
        meter.create_observable_gauge(
            "mcp_gateway_guard.downstream.up",
            [servers_up],
            description="1 if the server is connected",
        )
        meter.create_observable_gauge(
            "mcp_gateway_guard.downstream.failures",
            [server_failures],
            unit="{attempt}",
            description="connection attempts that failed in a row",
        )
        meter.create_observable_counter(
            "mcp_gateway_guard.downstream.restarts", [restarts], unit="{restart}"
        )
        meter.create_observable_gauge(
            "mcp_gateway_guard.approvals.pending", [pending], unit="{approval}"
        )

    def shutdown(self) -> None:
        """Flush and stop the exporters (bounded by ``EXPORT_TIMEOUT_SECONDS`` each)."""
        if self.enabled:
            set_trace_id_source(None)
        for stop in self._shutdown:
            try:
                stop()
            except Exception:
                log.warning("telemetry: flushing on shutdown failed", exc_info=True)
        self._shutdown.clear()

    # -- recording ---------------------------------------------------------- #
    @contextmanager
    def span(
        self, name: str, attributes: Mapping[str, Any] | None = None, *, server: bool = False
    ) -> Iterator[Span]:
        attrs = {k: v for k, v in (attributes or {}).items() if v is not None}
        kind = SpanKind.SERVER if server else SpanKind.INTERNAL
        with self.tracer.start_as_current_span(name, kind=kind, attributes=attrs) as span:
            yield span

    def record_call(self, record: Mapping[str, Any], span: Span | None = None) -> None:
        """Count one finished ``call_tool`` from its audit record, and close out its span."""
        status = str(record.get("status"))
        labels = {
            "server": str(record.get("server") or "unknown"),
            "decision": str(record.get("decision")),
            "status": status,
        }
        self._calls.add(1, labels)
        self._call_duration.record(
            float(record.get("duration_ms", 0.0)) / 1000,
            {"server": labels["server"], "status": status},
        )
        if span is not None and span.is_recording():
            for key in ("decision", "status", "rule", "check", "server", "approver"):
                value = record.get(key)
                if value is not None:
                    span.set_attribute(f"mcp_gateway_guard.{key}", str(value))
            if status in FAILURE_STATUSES:
                span.set_status(Status(StatusCode.ERROR, status))

    def record_search(self, mode: str, duration_ms: float, results: int) -> None:
        self._searches.add(1, {"mode": mode})
        self._search_duration.record(duration_ms / 1000, {"mode": mode})
        span = trace.get_current_span()
        if span.is_recording():
            span.set_attribute("mcp_gateway_guard.search.mode", mode)
            span.set_attribute("mcp_gateway_guard.search.results", results)


def current_trace_ids() -> tuple[str, str] | None:
    """(trace id, span id) of the current span in W3C hex form, or None."""
    ctx = trace.get_current_span().get_span_context()
    if not ctx.is_valid:
        return None
    return trace.format_trace_id(ctx.trace_id), trace.format_span_id(ctx.span_id)
