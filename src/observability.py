"""Request and job telemetry that excludes capture and session data."""

from collections import Counter
import json
import logging
from threading import Lock
from time import perf_counter
from uuid import uuid4

from .siem_delivery import DELIVERY_OUTCOMES


REQUEST_ID_HEADER = "X-Request-ID"
LOGGER = logging.getLogger("uvicorn.error.netra.requests")
HTTP_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"})


def _escape_label(value):
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class RequestObservability:
    """Keep process-local HTTP metrics keyed by registered route templates."""

    def __init__(self):
        self._lock = Lock()
        self._counts = Counter()
        self._duration_seconds = Counter()

    async def observe(self, request, call_next):
        request_id = uuid4().hex
        request.state.request_id = request_id
        start = perf_counter()
        status = 500
        try:
            response = await call_next(request)
            response.headers[REQUEST_ID_HEADER] = request_id
            status = response.status_code
            return response
        finally:
            duration = perf_counter() - start
            route = getattr(request.scope.get("route"), "path_format", None) or "unmatched"
            method = request.method if request.method in HTTP_METHODS else "OTHER"
            series = (method, route, status)
            with self._lock:
                self._counts[series] += 1
                self._duration_seconds[series] += duration
            LOGGER.info(json.dumps({
                "event": "http_request",
                "request_id": request_id,
                "method": method,
                "route": route,
                "status": status,
                "duration_ms": round(duration * 1000, 3),
            }, separators=(",", ":")))

    def prometheus(self, job_metrics, *, detector_ready, delivery_metrics=None):
        """Render Prometheus text without running storage or detector probes."""
        with self._lock:
            counts = sorted(self._counts.items())
            durations = self._duration_seconds.copy()

        lines = []

        def family(name, kind, help_text):
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {kind}")

        request_series = []
        for (method, route, status), count in counts:
            labels = f'method="{method}",route="{_escape_label(route)}",status="{status}"'
            request_series.append((labels, count, durations[method, route, status]))

        family("netra_http_requests_total", "counter", "HTTP responses by method, route template, and status.")
        for labels, count, _ in request_series:
            lines.append(f"netra_http_requests_total{{{labels}}} {count}")

        family("netra_http_request_duration_seconds", "summary", "Time until HTTP response headers are ready.")
        for labels, count, duration in request_series:
            lines.append(f"netra_http_request_duration_seconds_count{{{labels}}} {count}")
            lines.append(f"netra_http_request_duration_seconds_sum{{{labels}}} {duration}")

        jobs = job_metrics or {}
        for name, value, help_text in (
            ("detector_ready", detector_ready, "Whether the detector is loaded."),
            ("analysis_manager_available", jobs.get("available", 0), "Whether the analysis manager is open."),
            (
                "analysis_accepting_jobs", jobs.get("accepting_jobs", 0),
                "Whether the manager has global admission capacity.",
            ),
            ("analysis_capacity", jobs.get("capacity", 0), "Total slots for active analysis jobs."),
        ):
            family(f"netra_{name}", "gauge", help_text)
            lines.append(f"netra_{name} {int(value)}")

        family("netra_analysis_jobs", "gauge", "Active analysis jobs by state.")
        for state in ("uploading", "queued", "running", "canceling"):
            lines.append(f'netra_analysis_jobs{{state="{state}"}} {jobs.get(state, 0)}')

        family("netra_analysis_outcomes_total", "counter", "Analysis jobs entering a terminal state.")
        for state in ("completed", "failed", "canceled"):
            lines.append(f'netra_analysis_outcomes_total{{state="{state}"}} {jobs.get(f"{state}_total", 0)}')

        family("netra_analysis_duration_seconds", "summary", "Time spent processing jobs started by a worker.")
        lines.append(f'netra_analysis_duration_seconds_count {jobs.get("duration_seconds_count", 0)}')
        lines.append(f'netra_analysis_duration_seconds_sum {jobs.get("duration_seconds_sum", 0)}')

        queue_count = 0
        family("netra_analysis_queue_delay_seconds", "histogram", "Time from queuing or recovery to worker start.")
        for bound, count in jobs.get("queue_delay_seconds_buckets", (("+Inf", 0),)):
            queue_count += count
            lines.append(f'netra_analysis_queue_delay_seconds_bucket{{le="{bound}"}} {queue_count}')
        lines.append(f"netra_analysis_queue_delay_seconds_count {queue_count}")
        lines.append(f'netra_analysis_queue_delay_seconds_sum {jobs.get("queue_delay_seconds_sum", 0)}')

        delivery = delivery_metrics or {}
        family("netra_siem_delivery_attempts_total", "counter", "Collector delivery attempts by outcome.")
        for outcome in DELIVERY_OUTCOMES:
            lines.append(f'netra_siem_delivery_attempts_total{{outcome="{outcome}"}} {delivery.get(outcome, 0)}')
        family("netra_siem_delivery_duration_seconds", "summary", "Time spent attempting collector delivery.")
        lines.append(f"netra_siem_delivery_duration_seconds_count {sum(delivery.get(key, 0) for key in DELIVERY_OUTCOMES)}")
        lines.append(f'netra_siem_delivery_duration_seconds_sum {delivery.get("duration_seconds_sum", 0)}')
        return "\n".join(lines) + "\n"
