"""Scan orchestrator — runs scanners, emits events, stores results."""

from __future__ import annotations

import asyncio
import importlib
import logging
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from vibe_iterator.api_inventory import build_api_inventory
from vibe_iterator.config import Config, ScanTimingConfig
from vibe_iterator.crawler import browser as browser_mod
from vibe_iterator.diagnostics.run_logger import RunLogger
from vibe_iterator.discovery_memory import LEGACY_SIDECAR_NAME, write_discovery_memory_entry
from vibe_iterator.engine.discover_runner import (
    DiscoveryResult,
    run_discovery,
    write_discovery_sidecar,
)
from vibe_iterator.evidence.trace import TraceRecorder
from vibe_iterator.listeners.network import NetworkListener
from vibe_iterator.scanners.base import Finding, ScanEvent

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Score constants                                                              #
# --------------------------------------------------------------------------- #

SEVERITY_DEDUCTIONS: dict[str, int] = {
    "critical": 20, "high": 10, "medium": 4, "low": 1, "info": 0,
}

STAGE_MAX_DEDUCTIONS: dict[str, int] = {
    "dev": 60,
    "pre-deploy": 200,
    "post-deploy": 120,
    "all": 250,
}

GRADE_THRESHOLDS: list[tuple[int, str]] = [
    (90, "A"), (75, "B"), (60, "C"), (45, "D"), (0, "F"),
]

# --------------------------------------------------------------------------- #
# Result dataclasses                                                           #
# --------------------------------------------------------------------------- #

@dataclass
class ScannerResult:
    """Per-scanner outcome recorded in ScanResult.scanner_results."""

    scanner_name: str
    status: str                      # "passed"|"findings"|"skipped"|"timeout"|"error"
    findings_count: int
    duration_seconds: float | None
    skip_reason: str | None = None


@dataclass
class FindingMark:
    """A developer's marking applied to a Finding."""

    finding_id: str
    status: str                      # "resolved"|"accepted_risk"|"false_positive"|"none"
    note: str | None = None


@dataclass
class ScanResult:
    """Full result of a completed (or in-progress) scan run."""

    scan_id: str
    stage: str
    target: str
    status: str                      # "running"|"completed"|"error"|"cancelled"
    started_at: str                  # ISO 8601
    completed_at: str | None
    findings: list[Finding]
    scanner_results: list[ScannerResult]   # ordered by execution
    finding_marks: list[FindingMark]
    score: int | None
    score_grade: str | None
    duration_seconds: float | None
    pages_crawled: list[dict]        # [{"url": str, "status_code": int}]
    requests_captured: dict          # {"total": int, "GET": int, ...}
    stack_detected: str
    stack_detection_source: str
    second_account_used: bool
    scanner_overrides_applied: list[str] | None
    discovered_surface: DiscoveryResult | None = None
    trace_events: list[dict[str, Any]] = field(default_factory=list)
    trace_summary: dict[str, int] = field(default_factory=dict)
    timing_profile: dict[str, Any] = field(default_factory=dict)
    log_path: str | None = None


# --------------------------------------------------------------------------- #
# Scanner module registry                                                      #
# --------------------------------------------------------------------------- #

_SCANNER_MODULE_MAP: dict[str, str] = {
    "data_leakage":     "vibe_iterator.scanners.data_leakage",
    "rls_bypass":       "vibe_iterator.scanners.rls_bypass",
    "tier_escalation":  "vibe_iterator.scanners.tier_escalation",
    "bucket_limits":    "vibe_iterator.scanners.bucket_limits",
    "auth_check":       "vibe_iterator.scanners.auth_check",
    "client_tampering": "vibe_iterator.scanners.client_tampering",
    "sql_injection":    "vibe_iterator.scanners.sql_injection",
    "cors_check":       "vibe_iterator.scanners.cors_check",
    "xss_check":        "vibe_iterator.scanners.xss_check",
    "api_exposure":     "vibe_iterator.scanners.api_exposure",
    # --- Phase 7A: new security scanners ---
    "mass_assignment":        "vibe_iterator.scanners.mass_assignment",
    "info_disclosure":        "vibe_iterator.scanners.info_disclosure",
    "idor_check":             "vibe_iterator.scanners.idor_check",
    "http_method_tampering":  "vibe_iterator.scanners.http_method_tampering",
    "api_key_exposure":       "vibe_iterator.scanners.api_key_exposure",
    "rate_limit_check":       "vibe_iterator.scanners.rate_limit_check",
    "abuse_rate_limit_check": "vibe_iterator.scanners.abuse_rate_limit_check",
    "open_redirect_check":    "vibe_iterator.scanners.open_redirect_check",
    "path_traversal_check":   "vibe_iterator.scanners.path_traversal_check",
    "ssrf_check":             "vibe_iterator.scanners.ssrf_check",
    "csrf_check":             "vibe_iterator.scanners.csrf_check",
    "graphql_check":          "vibe_iterator.scanners.graphql_check",
    "webhook_check":          "vibe_iterator.scanners.webhook_check",
    "websocket_check":        "vibe_iterator.scanners.websocket_check",
    "unsafe_payload_check":   "vibe_iterator.scanners.unsafe_payload_check",
    "file_upload_check":      "vibe_iterator.scanners.file_upload_check",
    # --- Firebase ---
    "firebase_firestore": "vibe_iterator.scanners.firebase_firestore",
    "firebase_rtdb":      "vibe_iterator.scanners.firebase_rtdb",
    "firebase_storage":   "vibe_iterator.scanners.firebase_storage",
    "firebase_auth":      "vibe_iterator.scanners.firebase_auth",
    "firebase_functions": "vibe_iterator.scanners.firebase_functions",
}


def _load_scanner(name: str) -> Any:
    """Import and instantiate a scanner by name."""
    module_path = _SCANNER_MODULE_MAP[name]
    module = importlib.import_module(module_path)
    # Convention: each scanner module exposes a Scanner class
    return module.Scanner()


class _ScopedTraceRecorder:
    """Per-scanner facade that ignores writes after the scanner exits."""

    def __init__(self, backing: TraceRecorder) -> None:
        self._backing = backing
        self._active = True
        self._lock = threading.Lock()

    def deactivate(self) -> None:
        with self._lock:
            self._active = False

    def record(self, **kwargs: Any) -> Any:
        with self._lock:
            if not self._active:
                return None
            return self._backing.record(**kwargs)

    def add(self, event: Any) -> Any:
        with self._lock:
            if not self._active:
                return event
            return self._backing.add(event)


# --------------------------------------------------------------------------- #
# ScanRunner                                                                   #
# --------------------------------------------------------------------------- #

class ScanRunner:
    """Orchestrates the full scan lifecycle.

    Accepts an on_event callback so it can drive both the WebSocket (GUI mode)
    and stdout (headless mode) without knowing which it is talking to.
    """

    def __init__(
        self,
        config: Config,
        on_event: Callable[[ScanEvent], None],
        scanner_overrides: list[str] | None = None,
        browser_headless: bool = False,
        scan_id: str | None = None,
    ) -> None:
        self.config = config
        self.on_event = on_event
        self.scanner_overrides = scanner_overrides
        self.browser_headless = browser_headless
        self.scan_id = scan_id or str(uuid.uuid4())
        self._cancel_requested: bool = False
        self._active_task: asyncio.Task | None = None
        self._result: ScanResult | None = None
        self._run_logger: RunLogger | None = None
        self._run_log_context: Any | None = None

    def cancel(self) -> None:
        """Request cancellation. Engine stops after the current scanner finishes."""
        self._cancel_requested = True
        if self._active_task:
            self._active_task.cancel()

    def get_result(self) -> ScanResult | None:
        """Return the current or last completed ScanResult."""
        return self._result

    async def run(self, stage: str) -> ScanResult:
        """Execute all scanners for the given stage and return the ScanResult."""
        if stage == "discover":
            return await self._run_discovery()

        from vibe_iterator.crawler import auth as auth_mod
        from vibe_iterator.crawler import navigator as nav_mod
        from vibe_iterator.listeners.console import ConsoleListener
        from vibe_iterator.listeners.storage import StorageListener

        scan_id = self.scan_id
        started_at = datetime.now(timezone.utc).isoformat()
        scan_start = time.monotonic()

        # ------------------------------------------------------------------ #
        # 1. Resolve scanner list                                             #
        # ------------------------------------------------------------------ #
        stage_scanners = self.config.scanners_for_stage(stage)
        if not stage_scanners:
            raise ValueError(f"Unknown stage '{stage}' or stage has no scanners configured.")

        if self.scanner_overrides is not None:
            if not self.scanner_overrides:
                raise ValueError("scanner_overrides must include at least one scanner.")
            invalid = [s for s in self.scanner_overrides if s not in stage_scanners]
            if invalid:
                raise ValueError(
                    f"Invalid scanner_overrides for stage '{stage}': {invalid}. "
                    f"Valid names: {stage_scanners}"
                )
            resolved = self.scanner_overrides
        else:
            resolved = stage_scanners

        # ------------------------------------------------------------------ #
        # Initialize result (status=running so 409 guard works immediately)  #
        # ------------------------------------------------------------------ #
        self._result = ScanResult(
            scan_id=scan_id,
            stage=stage,
            target=self.config.target,
            status="running",
            started_at=started_at,
            completed_at=None,
            findings=[],
            scanner_results=[],
            finding_marks=[],
            score=None,
            score_grade=None,
            duration_seconds=None,
            pages_crawled=[],
            requests_captured={"total": 0, "GET": 0, "POST": 0, "PUT": 0, "DELETE": 0, "PATCH": 0},
            stack_detected=self.config.stack.backend,
            stack_detection_source=self.config.stack.detection_source,
            second_account_used=False,
            scanner_overrides_applied=self.scanner_overrides,
            trace_events=[],
            trace_summary=_empty_trace_summary(),
            timing_profile=_scan_timing_profile(self.config),
        )
        self._start_run_logging(stage)
        trace_recorder = TraceRecorder()
        last_trace_emit_count = 0

        def _sync_trace_events() -> None:
            nonlocal last_trace_emit_count

            trace_events = trace_recorder.to_list()
            for event in trace_events[last_trace_emit_count:]:
                self._emit("trace_event", event)
            last_trace_emit_count = len(trace_events)
            self._result.trace_events = trace_events
            self._result.trace_summary = trace_recorder.summary()

        self._emit("scan_started", {
            "stage": stage,
            "target": self.config.target,
            "scanner_count": len(resolved),
            "scanner_names": resolved,
            "pages": self.config.pages,
            "log_path": self._result.log_path,
        })

        # ------------------------------------------------------------------ #
        # 2. Launch browser and attach listeners                             #
        # ------------------------------------------------------------------ #
        session = None
        network = NetworkListener()
        console = ConsoleListener()
        storage = StorageListener()

        try:
            session = browser_mod.launch(headless=self.browser_headless)
            network.attach(session)
            console.attach(session)

            # ---------------------------------------------------------------- #
            # 3. Authenticate                                                  #
            # ---------------------------------------------------------------- #
            self._emit("scanner_progress", {
                "scanner_name": "auth",
                "message": f"Authenticating as {_mask(self.config.test_email)}...",
                "level": "info",
            })
            try:
                auth_mod.login(session, self.config, account=1)
                self._emit("scanner_progress", {
                    "scanner_name": "auth",
                    "message": "✓ Authentication successful",
                    "level": "info",
                })
            except Exception as exc:
                self._emit("scan_error", {
                    "error_type": "target_unreachable",
                    "error": str(exc),
                    "recoverable": False,
                })
                self._result.status = "error"
                self._result.completed_at = datetime.now(timezone.utc).isoformat()
                return self._result

            # ---------------------------------------------------------------- #
            # 4. Crawl pages                                                   #
            # ---------------------------------------------------------------- #
            def _on_page(meta: Any) -> None:
                self._emit("page_navigated", {"url": meta.url, "status_code": meta.status_code})
                storage.capture(session)

            crawled_pages = nav_mod.crawl_pages(
                session,
                self.config,
                on_page=_on_page,
                network_listener=network,
                on_progress=self._on_page_progress,
            )
            self._result.pages_crawled = [
                {"url": page.url, "status_code": page.status_code} for page in crawled_pages
            ]
            api_inventory = build_api_inventory(
                network,
                self.config.target,
                self.config.api_intelligence,
                trace_recorder=trace_recorder,
            )
            self._result.discovered_surface = DiscoveryResult(
                pages=[p["url"] for p in self._result.pages_crawled],
                api_endpoints=[
                    f"{endpoint.method} {endpoint.normalized_path}"
                    for endpoint in api_inventory.endpoints
                ],
                discovered_at=api_inventory.generated_at,
                api_inventory=api_inventory,
            )
            _persist_discovered_surface(self.config, self._result.discovered_surface)
            _sync_trace_events()

            # ---------------------------------------------------------------- #
            # 5. Load scanner instances                                        #
            # ---------------------------------------------------------------- #
            scanners: list[Any] = []
            for name in resolved:
                try:
                    scanners.append(_load_scanner(name))
                except Exception as exc:
                    logger.warning("Could not load scanner '%s': %s", name, exc)

            listeners = {
                "network": network,
                "console": console,
                "storage": storage,
                "api_inventory": api_inventory,
            }

            # ---------------------------------------------------------------- #
            # 6. Run each scanner                                              #
            # ---------------------------------------------------------------- #
            for idx, scanner in enumerate(scanners):
                if self._cancel_requested:
                    self._emit("scan_cancelled", {
                        "scanner_name_at_cancel": scanner.name,
                        "findings_so_far": len(self._result.findings),
                        "duration_seconds": time.monotonic() - scan_start,
                    })
                    self._result.status = "cancelled"
                    self._result.completed_at = datetime.now(timezone.utc).isoformat()
                    self._result.duration_seconds = time.monotonic() - scan_start
                    return self._result

                # Stack check
                if scanner.requires_stack != ["any"] and \
                        self.config.stack.backend not in scanner.requires_stack:
                    reason = f"Requires {scanner.requires_stack[0]} stack — detected: {self.config.stack.backend}"
                    self._emit("scanner_skipped", {"scanner_name": scanner.name, "reason": reason})
                    self._result.scanner_results.append(ScannerResult(
                        scanner_name=scanner.name, status="skipped",
                        findings_count=0, duration_seconds=None, skip_reason=reason,
                    ))
                    continue

                self._emit("scanner_started", {
                    "scanner_name": scanner.name,
                    "category": scanner.category,
                    "index": idx + 1,
                    "total": len(scanners),
                })

                scanner_start = time.monotonic()
                findings: list[Finding] = []
                scoped_trace_recorder = _ScopedTraceRecorder(trace_recorder)
                scanner_listeners = {**listeners, "trace_recorder": scoped_trace_recorder}

                def _finish_scoped_trace() -> None:
                    scoped_trace_recorder.deactivate()
                    _sync_trace_events()

                try:
                    self._active_task = asyncio.create_task(
                        asyncio.to_thread(scanner.run, session, scanner_listeners, self.config)
                    )
                    findings = await asyncio.wait_for(
                        self._active_task,
                        timeout=self.config.scanner_timeout_seconds,
                    )
                except asyncio.TimeoutError:
                    self._emit("scan_error", {
                        "error_type": "scanner_timeout",
                        "error": f"Scanner '{scanner.name}' exceeded {self.config.scanner_timeout_seconds}s",
                        "scanner_name": scanner.name,
                        "recoverable": True,
                    })
                    self._result.scanner_results.append(ScannerResult(
                        scanner_name=scanner.name, status="timeout",
                        findings_count=0, duration_seconds=self.config.scanner_timeout_seconds,
                    ))
                    _finish_scoped_trace()
                    continue
                except asyncio.CancelledError:
                    self._emit("scan_cancelled", {
                        "scanner_name_at_cancel": scanner.name,
                        "findings_so_far": len(self._result.findings),
                        "duration_seconds": time.monotonic() - scan_start,
                    })
                    self._result.status = "cancelled"
                    self._result.completed_at = datetime.now(timezone.utc).isoformat()
                    self._result.duration_seconds = round(time.monotonic() - scan_start, 2)
                    _finish_scoped_trace()
                    return self._result
                except Exception as exc:
                    logger.exception("Scanner '%s' raised an exception", scanner.name)
                    self._emit("scan_error", {
                        "error_type": "scanner_exception",
                        "error": str(exc),
                        "scanner_name": scanner.name,
                        "recoverable": True,
                    })
                    self._result.scanner_results.append(ScannerResult(
                        scanner_name=scanner.name, status="error",
                        findings_count=0, duration_seconds=time.monotonic() - scanner_start,
                    ))
                    _finish_scoped_trace()
                    continue
                finally:
                    self._active_task = None

                duration = time.monotonic() - scanner_start

                # Track second account usage
                if scanner.requires_second_account and self.config.second_account_configured:
                    self._result.second_account_used = True

                # Emit + store each finding
                for f in findings:
                    self._result.findings.append(f)
                    self._emit("finding", {
                        "finding_id": f.id,
                        "fingerprint": f.fingerprint,
                        "scanner": f.scanner,
                        "severity": f.severity.value,
                        "title": f.title,
                        "description": f.description,
                        "category": f.category,
                        "page": f.page,
                    })

                _finish_scoped_trace()

                outcome = "passed" if not findings else "findings"
                self._emit("scanner_completed", {
                    "scanner_name": scanner.name,
                    "outcome": outcome,
                    "findings_count": len(findings),
                    "duration_seconds": round(duration, 2),
                })
                self._result.scanner_results.append(ScannerResult(
                    scanner_name=scanner.name, status=outcome,
                    findings_count=len(findings), duration_seconds=round(duration, 2),
                ))

            # ---------------------------------------------------------------- #
            # 7. Finalize                                                      #
            # ---------------------------------------------------------------- #
            self._result.requests_captured = network.summary()
            score, grade = compute_score(self._result.findings, stage)
            self._result.score = score
            self._result.score_grade = grade
            self._result.status = "completed"
            self._result.completed_at = datetime.now(timezone.utc).isoformat()
            self._result.duration_seconds = round(time.monotonic() - scan_start, 2)

            by_severity = _severity_counts(self._result.findings)
            self._emit("scan_completed", {
                "total_findings": len(self._result.findings),
                "by_severity": by_severity,
                "duration_seconds": self._result.duration_seconds,
                "score": score,
                "score_grade": grade,
                "scanners_run": sum(1 for r in self._result.scanner_results if r.status != "skipped"),
                "scanners_skipped": sum(1 for r in self._result.scanner_results if r.status == "skipped"),
            })

        except Exception as exc:
            logger.exception("Unrecoverable scan error")
            self._emit("scan_error", {
                "error_type": "browser_crash",
                "error": str(exc),
                "recoverable": False,
            })
            if self._result:
                self._result.status = "error"
                self._result.completed_at = datetime.now(timezone.utc).isoformat()
                self._result.duration_seconds = round(time.monotonic() - scan_start, 2)
        finally:
            try:
                network.detach()
                console.detach()
            except Exception:
                pass
            if session:
                session.quit()
            self._stop_run_logging()

        assert self._result is not None
        return self._result

    async def _run_discovery(self) -> ScanResult:
        """Run the spider/discovery pipeline and return a ScanResult."""
        scan_id = self.scan_id
        started_at = datetime.now(timezone.utc).isoformat()
        scan_start = time.monotonic()

        self._result = ScanResult(
            scan_id=scan_id,
            stage="discover",
            target=self.config.target,
            status="running",
            started_at=started_at,
            completed_at=None,
            findings=[],
            scanner_results=[],
            finding_marks=[],
            score=None,
            score_grade=None,
            duration_seconds=None,
            pages_crawled=[],
            requests_captured={"total": 0, "GET": 0, "POST": 0, "PUT": 0, "DELETE": 0, "PATCH": 0},
            stack_detected=self.config.stack.backend,
            stack_detection_source=self.config.stack.detection_source,
            second_account_used=False,
            scanner_overrides_applied=None,
            discovered_surface=None,
            trace_events=[],
            trace_summary=_empty_trace_summary(),
            timing_profile=_scan_timing_profile(self.config),
        )
        self._start_run_logging("discover")

        self._emit("scan_started", {
            "stage": "discover",
            "target": self.config.target,
            "scanner_count": 0,
            "scanner_names": [],
            "pages": self.config.pages,
            "log_path": self._result.log_path,
        })

        session = None
        network = NetworkListener()
        try:
            session = browser_mod.launch(headless=self.browser_headless)
            network.attach(session)

            def _on_progress(msg: str) -> None:
                self._emit("scanner_progress", {
                    "scanner_name": "spider",
                    "message": msg,
                    "level": "info",
                })

            discovery = run_discovery(
                self.config, session, network,
                on_progress=_on_progress,
            )
            self._result.discovered_surface = discovery
            self._result.requests_captured = network.summary()
            self._result.status = "completed"
            self._result.completed_at = datetime.now(timezone.utc).isoformat()
            self._result.duration_seconds = round(time.monotonic() - scan_start, 2)

            self._emit("scan_completed", {
                "total_findings": 0,
                "by_severity": {},
                "duration_seconds": self._result.duration_seconds,
                "score": None,
                "score_grade": None,
                "scanners_run": 0,
                "scanners_skipped": 0,
            })

        except Exception as exc:
            logger.exception("Discovery run failed")
            self._emit("scan_error", {
                "error_type": "browser_crash",
                "error": str(exc),
                "recoverable": False,
            })
            if self._result:
                self._result.status = "error"
                self._result.completed_at = datetime.now(timezone.utc).isoformat()
                self._result.duration_seconds = round(time.monotonic() - scan_start, 2)

        finally:
            try:
                network.detach()
            except Exception:
                pass
            if session:
                session.quit()
            self._stop_run_logging()

        assert self._result is not None
        return self._result

    def _emit(self, event_type: str, data: dict[str, Any]) -> None:
        event = ScanEvent.now(event_type, data)
        if self._run_logger is not None:
            try:
                self._run_logger.log_event(event.type, event.data)
            except Exception:
                logger.debug("Could not write scan event to diagnostic log", exc_info=True)
        try:
            self.on_event(event)
        except Exception:
            pass

    def _on_page_progress(self, event: dict[str, Any]) -> None:
        self._emit(event["type"], event["data"])

    def _start_run_logging(self, stage: str) -> None:
        if self._run_logger is not None:
            return
        self._run_logger = RunLogger(
            scan_id=self.scan_id,
            stage=stage,
            target=self.config.target,
            logs_dir=_logs_dir_for_config(self.config),
        )
        self._run_log_context = self._run_logger.attach_python_logging()
        self._run_log_context.__enter__()
        if self._result is not None:
            self._result.log_path = str(self._run_logger.path)

    def _stop_run_logging(self) -> None:
        if self._run_log_context is not None:
            try:
                self._run_log_context.__exit__(None, None, None)
            finally:
                self._run_log_context = None
        if self._run_logger is not None:
            self._run_logger.close()
            self._run_logger = None


def _persist_discovered_surface(config: Config, surface: DiscoveryResult) -> None:
    config_dir = _config_dir_for_discovery(config)
    if config_dir is None:
        return

    backend_url = getattr(config, "backend_url", None)
    backend_url = backend_url.strip() if isinstance(backend_url, str) and backend_url.strip() else None
    pages = _dedupe_preserve(
        _page_path_for_target(page, config.target)
        for page in surface.pages
    )
    api_endpoints = _dedupe_preserve(surface.api_endpoints)
    persisted = DiscoveryResult(
        pages=pages,
        api_endpoints=api_endpoints,
        discovered_at=surface.discovered_at,
        api_inventory=surface.api_inventory,
    )

    try:
        write_discovery_sidecar(
            persisted,
            config_dir / LEGACY_SIDECAR_NAME,
            target_url=config.target,
            backend_url=backend_url,
        )
        write_discovery_memory_entry(
            config_dir,
            frontend_url=config.target,
            backend_url=backend_url,
            pages=persisted.pages,
            api_endpoints=persisted.api_endpoints,
            discovered_at=persisted.discovered_at,
            api_inventory=persisted.api_inventory,
        )
    except Exception as exc:
        logger.warning("Could not persist discovery surface: %s", exc)


def _config_dir_for_discovery(config: Config) -> Path | None:
    results_dir = getattr(config, "results_dir", None)
    if not isinstance(results_dir, (str, Path)):
        return None
    return Path(results_dir).parent


def _logs_dir_for_config(config: Config) -> Path:
    results_dir = getattr(config, "results_dir", None)
    if isinstance(results_dir, (str, Path)):
        return Path(results_dir).parent / "logs"
    return Path.cwd() / "logs"


def _page_path_for_target(page: str, target: str) -> str:
    text = str(page or "").strip()
    if not text:
        return "/"
    parsed_page = urlparse(text)
    if parsed_page.scheme and parsed_page.netloc:
        page_origin = f"{parsed_page.scheme}://{parsed_page.netloc}".lower()
        target_origin = _origin_for_url(target)
        if page_origin == target_origin:
            return parsed_page.path or "/"
        return text
    if not text.startswith("/"):
        text = "/" + text
    return text


def _origin_for_url(url: str) -> str:
    parsed = urlparse(str(url or ""))
    if not parsed.scheme or not parsed.netloc:
        return ""
    return f"{parsed.scheme}://{parsed.netloc}".lower()


def _dedupe_preserve(values: Any) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


# --------------------------------------------------------------------------- #
# Score computation                                                            #
# --------------------------------------------------------------------------- #

def compute_score(findings: list[Finding], stage: str) -> tuple[int, str]:
    """Compute a 0–100 score and letter grade from findings."""
    raw_deduction = sum(SEVERITY_DEDUCTIONS.get(f.severity.value, 0) for f in findings)
    stage_max = STAGE_MAX_DEDUCTIONS.get(stage, 200)
    normalized_deduction = min(100, int((raw_deduction / stage_max) * 100))
    score = max(0, 100 - normalized_deduction)
    grade = next(g for threshold, g in GRADE_THRESHOLDS if score >= threshold)
    return score, grade


# --------------------------------------------------------------------------- #
# Helpers                                                                      #
# --------------------------------------------------------------------------- #

def _severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    return counts


def _empty_trace_summary() -> dict[str, int]:
    return {
        "total": 0,
        "failed": 0,
        "passed": 0,
        "skipped": 0,
        "inconclusive": 0,
        "error": 0,
    }


def _scan_timing_profile(config: Any) -> dict[str, Any]:
    scan_timing = getattr(config, "scan_timing", None)
    if not isinstance(scan_timing, ScanTimingConfig):
        scan_timing = ScanTimingConfig()
    return asdict(scan_timing)


def _mask(email: str) -> str:
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    return local[:1] + "***@" + domain
