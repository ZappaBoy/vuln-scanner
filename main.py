import logging
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from vuln_scanner.config.loader import build_arg_parser, load_config
from vuln_scanner.config.models import ReportFormat
from vuln_scanner.defectdojo import DefectDojoClient
from vuln_scanner.model import Assessment
from vuln_scanner.orchestrator import ProgressAwareHandler, ScanOrchestrator
from vuln_scanner.pipeline import ReconPipeline
from vuln_scanner.plugins import load_plugins
from vuln_scanner.port_router import extract_web_targets
from vuln_scanner.reports import get_reporter
from vuln_scanner.scope import ScopeValidator
from vuln_scanner.store.recorder import RunRecorder
from vuln_scanner.tools import TOOL_REGISTRY

_REPORT_EXT = {
    ReportFormat.MARKDOWN: "md",
    ReportFormat.HTML: "html",
    ReportFormat.JSON: "json",
    ReportFormat.PDF: "pdf",
    ReportFormat.SARIF: "sarif",
    ReportFormat.CYCLONEDX: "cdx.json",
}

# ── Logging setup ─────────────────────────────────────────────────────────────

_FMT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
_FMT_COLOR = "%(asctime)s %(levelname_color)s %(name_short)s: %(message)s"
_DATEFMT = "%H:%M:%S"

_LEVEL_COLORS = {
    logging.DEBUG: "\033[36m",  # cyan
    logging.INFO: "\033[32m",  # green
    logging.WARNING: "\033[33m",  # yellow
    logging.ERROR: "\033[31m",  # red
    logging.CRITICAL: "\033[1;31m",  # bold red
}
_RESET = "\033[0m"


class _ColorFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        color = _LEVEL_COLORS.get(record.levelno, "")
        record.levelname_color = f"{color}{record.levelname:<8}{_RESET}"
        # Shorten logger names: vuln_scanner.tools.nmap → tools.nmap
        parts = record.name.split(".")
        record.name_short = ".".join(parts[-2:]) if len(parts) > 2 else record.name
        return super().format(record)


def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    root = logging.getLogger()
    root.setLevel(level)

    handler = ProgressAwareHandler(sys.stderr)
    handler.setLevel(level)
    if sys.stderr.isatty():
        handler.setFormatter(_ColorFormatter(_FMT_COLOR, datefmt=_DATEFMT))
    else:
        handler.setFormatter(logging.Formatter(_FMT, datefmt=_DATEFMT))
    root.addHandler(handler)


def _add_file_handler(log_path: Path) -> None:
    handler = logging.FileHandler(log_path, encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter(_FMT, datefmt=_DATEFMT))
    logging.getLogger().addHandler(handler)


def _cmd_list_tools(registry: dict) -> None:
    from vuln_scanner.tools.target import _ALL_TARGET_TYPES

    tools = sorted(registry.values(), key=lambda c: (c().category, c().name))
    print(f"{len(tools)} tool(s) registered:\n")
    print(f"  {'NAME':<24} {'CATEGORY':<16} TARGET TYPES")
    print("  " + "-" * 70)
    for cls in tools:
        t = cls()
        if t.applicable_targets is _ALL_TARGET_TYPES:
            types_str = "all"
        else:
            types_str = ", ".join(sorted(tp.value for tp in t.applicable_targets))
        print(f"  {t.name:<24} {t.category:<16} {types_str}")


def _cmd_dry_run(config, registry: dict) -> None:
    from vuln_scanner.orchestrator import ScanOrchestrator

    tools = [cls() for cls in registry.values()]
    orchestrator = ScanOrchestrator(config=config, tools=tools)
    active_tools = orchestrator._filter_tools()
    targets = config.scan.targets

    tasks = [(tool, target) for tool in active_tools for target in targets if tool.applies_to(target)]

    print(
        f"Dry run — {len(tasks)} task(s) would execute "
        f"(mode={config.scan.mode.value}, workers={config.scan.max_concurrent}):\n"
    )
    print(f"  {'TOOL':<24} {'CATEGORY':<16} TARGET")
    print("  " + "-" * 72)
    for tool, target in sorted(tasks, key=lambda x: (x[0].category, x[0].name)):
        timeout = getattr(config.tools, "timeouts", {}).get(tool.name, config.scan.timeout)
        print(f"  {tool.name:<24} {tool.category:<16} {target}  (timeout={timeout}s)")
    print(f"\n  Total: {len(active_tools)} tool(s) × {len(targets)} target(s) = {len(tasks)} task(s)")


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    _setup_logging(args.verbose)
    log = logging.getLogger(__name__)

    config = load_config(args)

    if getattr(args, "serve", False):
        import uvicorn

        from vuln_scanner.api.app import create_app

        uvicorn.run(create_app(config.store.path), host=args.host, port=args.port)
        sys.exit(0)

    if getattr(args, "list_runs", False):
        from vuln_scanner.store import open_store

        store = None
        try:
            store = open_store(config.store.path)
            with store._lock:
                rows = store._conn.execute("SELECT * FROM runs ORDER BY started_at DESC").fetchall()
            if not rows:
                print("No stored runs.")
            for row in rows:
                print(f"{row['id']:<32} {row['status']:<10} {row['started_at']}  {row['report_dir']}")
        except Exception as exc:
            log.error("Could not list runs: %s", exc)
            sys.exit(1)
        finally:
            if store is not None:
                store.close()
        sys.exit(0)

    if getattr(args, "diff", None):
        from vuln_scanner.store import open_store
        from vuln_scanner.store.diff import diff_runs, format_diff

        store = None
        try:
            store = open_store(config.store.path)
            result = diff_runs(store, *args.diff)
        except Exception as exc:
            log.error("Run diff failed: %s", exc)
            sys.exit(1)
        finally:
            if store is not None:
                store.close()
        print(format_diff(result))
        sys.exit(0)

    # Load plugins (extends TOOL_REGISTRY in-place)
    plugin_registry = dict(TOOL_REGISTRY)
    load_plugins(config.plugins, plugin_registry)

    if args.list_tools:
        _cmd_list_tools(plugin_registry)
        sys.exit(0)

    if (
        getattr(args, "waivers", False)
        or getattr(args, "waive", None) is not None
        or getattr(args, "suppress", None) is not None
    ):
        from vuln_scanner.store import open_store
        from vuln_scanner.tools.enums import FindingStatus

        store = None
        try:
            store = open_store(config.store.path)
            if getattr(args, "waivers", False):
                rows = store.list_waivers()
                if not rows:
                    print("No active waivers.")
                for row in rows:
                    print(
                        f"{row['status']:<14} {row['fingerprint'][:12]} "
                        f"owner={row['owner'] or '—'} expires={row['expires_at'] or '—'} {row['note']}"
                    )
            else:
                finding_id = args.waive if args.waive is not None else args.suppress
                if not args.reason:
                    log.error("--waive/--suppress requires --reason.")
                    sys.exit(1)
                status = FindingStatus.RISK_ACCEPTED if args.waive is not None else FindingStatus.FALSE_POSITIVE
                finding = store.get_finding(finding_id)
                store.set_waiver(finding["fingerprint"], status.value, args.reason, args.owner, args.until)
                print(f"Recorded {status.value} for finding {finding_id} ({finding['fingerprint'][:12]}).")
        except Exception as exc:
            log.error("Waiver operation failed: %s", exc)
            sys.exit(1)
        finally:
            if store is not None:
                store.close()
        sys.exit(0)

    if getattr(args, "retest", None) is not None:
        from vuln_scanner.store import open_store
        from vuln_scanner.store.retest import RetestVerdict, retest_finding

        store = None
        try:
            store = open_store(config.store.path)
            result = retest_finding(store, args.retest, config, plugin_registry)
        except Exception as exc:
            log.error("Retest failed: %s", exc)
            sys.exit(1)
        finally:
            if store is not None:
                store.close()
        print(f"Retest finding {result.finding_id}: {result.verdict.value} ({result.tool} -> {result.target})")
        if result.notes:
            print(f"  {result.notes}")
        sys.exit(0 if result.verdict != RetestVerdict.ERROR else 1)

    resume_run = None
    if getattr(args, "resume", None) is not None:
        from vuln_scanner.store import open_store

        store = None
        try:
            store = open_store(config.store.path)
            resume_run = store.latest_incomplete() if args.resume == "__latest__" else store.get_run(args.resume)
        except Exception as exc:
            log.error("Could not load run for resume: %s", exc)
            sys.exit(1)
        finally:
            if store is not None:
                store.close()
        if resume_run is None:
            log.error("No incomplete run to resume.")
            sys.exit(1)
        if resume_run["status"] == "completed":
            log.error("Run %s is already completed; use --diff or a new scan.", resume_run["id"])
            sys.exit(1)
        import json as _json

        config.scan.targets = _json.loads(resume_run["targets_json"])
        log.info("Resuming run %s (%d stored target(s)).", resume_run["id"], len(config.scan.targets))

    if not config.scan.targets:
        log.error("No targets specified. Use --targets or set VS_TARGETS.")
        sys.exit(1)

    # ── Scope validation ──────────────────────────────────────────────────────
    scope = ScopeValidator.from_config(config.scope)
    # Validate user-provided targets (not strict — they're explicit).
    # This removes any that are explicitly excluded.
    targets = scope.filter(config.scan.targets, discovered=False)
    if not targets:
        log.error("All targets were denied by scope rules. Check [scope] config.")
        sys.exit(1)
    if len(targets) < len(config.scan.targets):
        log.warning(
            "%d target(s) removed by scope rules.",
            len(config.scan.targets) - len(targets),
        )

    # ── Nuclei template update (pre-scan) ─────────────────────────────────────
    if config.nuclei.update_templates:
        from vuln_scanner.tools.nuclei import configure as nuclei_configure
        from vuln_scanner.tools.nuclei import update_templates

        update_templates(config.nuclei)
    else:
        from vuln_scanner.tools.nuclei import configure as nuclei_configure
    nuclei_configure(config.nuclei)

    # ── Run directory — all assets for this scan go here ─────────────────────
    if resume_run is not None:
        run_id = resume_run["id"]
        run_dir = Path(resume_run["report_dir"])
        timestamp = resume_run["started_at"]
    else:
        timestamp = datetime.now(tz=timezone.utc).strftime("%Y%m%d_%H%M%S")
        run_id = f"run_{timestamp}_{uuid.uuid4().hex[:6]}"
        run_dir = Path(config.report.output_dir) / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    _add_file_handler(run_dir / "scan.log")
    log.info("Run directory: %s", run_dir)

    # Point gowitness at this run's screenshots subdirectory
    from vuln_scanner.tools.gowitness import configure as gowitness_configure

    gowitness_configure(run_dir / "screenshots")

    # Build and validate LLM config eagerly so config errors fail fast
    llm_config = config.build_llm_config()
    try:
        llm_config.validate_active()
    except ValueError as exc:
        log.error("LLM configuration error: %s", exc)
        sys.exit(1)

    log.info("Scan mode: %s", config.scan.mode.value)
    if config.scan.proxy:
        log.info("Proxy: %s", config.scan.proxy)
    if llm_config.is_active:
        log.info("LLM analysis: enabled (model=%s)", llm_config.model)
    else:
        log.info("LLM analysis: disabled")

    # ── Phase: Recon pipeline (HOST targets → discovered URLs) ────────────────
    try:
        pipeline = ReconPipeline(config.recon, scope)
        discovered = pipeline.discover(targets)
        if discovered:
            log.info("Recon discovered %d new target(s).", len(discovered))
            targets = targets + discovered
    except Exception:
        log.exception("Recon pipeline failed — continuing with original targets.")

    # Patch the config targets with the fully expanded list
    config.scan.targets = targets

    if args.dry_run:
        _cmd_dry_run(config, plugin_registry)
        sys.exit(0)

    results: list = []
    assessment: Assessment | None = None
    coverage_gaps: list = []
    exit_code = 0

    recorder = RunRecorder.from_config(config, run_id=run_id, run_dir=run_dir, targets=targets)
    recorder.start(existing=resume_run is not None)
    skip_pairs = recorder.store.completed_pairs(run_id) if resume_run is not None and recorder.store else set()

    # ── Phase: Main scan ──────────────────────────────────────────────────────
    tool_log_dir = run_dir / "tool_logs"
    tools = [cls() for cls in plugin_registry.values()]
    orchestrator = ScanOrchestrator(
        config=config,
        tools=tools,
        log_dir=tool_log_dir,
        recorder=recorder,
        skip_pairs=skip_pairs,
    )
    try:
        results = orchestrator.run()
    except Exception:
        log.exception("Main scan failed.")
        exit_code = 1
    coverage_gaps.extend(orchestrator.coverage_gaps)

    # ── Phase: Port routing (skipped on resume; prior results are loaded) ─────
    try:
        web_from_ports = (
            [] if resume_run is not None else extract_web_targets(results, scope=scope, existing=set(targets))
        )
        if web_from_ports:
            log.info("Port routing: %d new web target(s) from open ports.", len(web_from_ports))
            targets = targets + web_from_ports
            config.scan.targets = targets
            from vuln_scanner.tools.enums import TargetType

            web_only_tools = [t for t in tools if TargetType.URL in t.applicable_targets or not t.applicable_targets]
            web_config = config.model_copy(deep=True)
            web_config.scan.targets = web_from_ports
            web_orchestrator = ScanOrchestrator(
                config=web_config, tools=web_only_tools, log_dir=tool_log_dir, recorder=recorder
            )
            results = list(results) + web_orchestrator.run()
            coverage_gaps.extend(web_orchestrator.coverage_gaps)
    except Exception:
        log.exception("Port routing scan failed — using main scan results.")

    # ── Phase: Merge prior results on resume ─────────────────────────────────
    if resume_run is not None and recorder.store is not None:
        prior = recorder.store.load_results(run_id)
        results = prior + list(results)
        log.info("Resume: loaded %d completed tool result(s) from the store.", len(prior))

    # ── Phase: Assessment assembly ────────────────────────────────────────────
    try:
        assessment = Assessment.from_results(
            results,
            metadata={"scan_mode": config.scan.mode.value, "timestamp": timestamp},
            chain_edges=orchestrator.chain_edges,
            assets_by_type=orchestrator.assets_by_type,
            waves_run=orchestrator.waves_run,
            coverage_gaps=coverage_gaps,
            targets=targets,
        )
    except Exception:
        log.exception("Assessment assembly failed.")
        exit_code = 1

    # ── Phase: LLM analysis ───────────────────────────────────────────────────
    analyzer = None
    if assessment is not None and llm_config.is_active:
        try:
            from vuln_scanner.llm.analyzer import LLMAnalyzer

            analyzer = LLMAnalyzer(llm_config)
            assessment = analyzer.analyze(assessment)
        except Exception:
            log.exception("LLM analysis failed — report will not include AI triage.")

    # ── Phase: PoC generation & execution ────────────────────────────────────
    if assessment is not None and llm_config.is_active and llm_config.features.generate_poc:
        try:
            from vuln_scanner.poc.generator import PocGenerator

            poc_cfg = llm_config.poc
            assets_dir = Path(poc_cfg.assets_dir) if poc_cfg.assets_dir else run_dir / "poc"
            generator = PocGenerator(llm_config)
            pocs = generator.generate(assessment, assets_dir)
            assessment.poc_asset_paths = [p.script_path for p in pocs if p.script_path]

            if llm_config.features.execute_poc and pocs:
                from vuln_scanner.poc.runner import PocRunner

                runner = PocRunner(llm_config)
                pocs = runner.run_all(pocs, assessment)
                confirmed = [p for p in pocs if p.verdict.value in ("confirmed", "inconclusive")]
                if confirmed and llm_config.features.mitigation and analyzer is not None:
                    poc_plans = assessment.metadata.get("llm_poc_plans", {})
                    for r in assessment.results:
                        try:
                            analyzer._mitigation_for_result(r, poc_plans)
                        except Exception as exc:
                            log.warning("Post-PoC mitigation failed for %s/%s: %s", r.tool, r.target, exc)
        except Exception:
            log.exception("PoC phase failed — continuing without PoC artifacts.")

    # ── Phase: Agentic testing (bug-bounty / pentester) ───────────────────────
    # Container-only, opt-in.  Runs configured agents sequentially after the
    # static LLM pass; attaches AgentReports + writes submission artifacts.
    agents_cfg = config.build_agents_config()
    if assessment is not None and agents_cfg.enabled:
        try:
            from vuln_scanner.agents.guards import is_in_container
            from vuln_scanner.agents.runner import AgentOrchestrator, build_allowlist_hosts
            from vuln_scanner.agents.submission import write_submissions

            if not is_in_container():
                log.warning("Agent phase skipped: agents require VS_IN_CONTAINER=1.")
            else:
                allowlist = build_allowlist_hosts(targets)
                agent_orch = AgentOrchestrator(
                    agents_cfg=agents_cfg,
                    llm_config=llm_config,
                    scope=scope,
                    run_dir=run_dir,
                    mode=config.scan.mode,
                    allowlist_hosts=allowlist,
                    code_languages=llm_config.poc.languages,
                    oob_server=config.nuclei.interactsh_server,
                    oob_token=config.nuclei.interactsh_token,
                )
                reports = agent_orch.run(assessment)
                assessment.agent_reports = reports
                if reports:
                    written = write_submissions(
                        reports,
                        agents_cfg.submission,
                        run_dir / "agent_submissions",
                        default_formats=[f.value for f in config.report.formats],
                    )
                    if written:
                        assessment.poc_asset_paths += written

                    # Bridge agent findings into the findings pipeline so they
                    # count in stats and can be clustered/summarized, then
                    # re-run clustering + executive summary to include them.
                    from vuln_scanner.agents.bridge import bridge_into_assessment

                    bridged = bridge_into_assessment(assessment)
                    if bridged and analyzer is not None and llm_config.features.cluster:
                        try:
                            analyzer._cluster(assessment)
                        except Exception as exc:
                            log.warning("Post-agent clustering failed: %s", exc)

                    log.info(
                        "Agent phase: %d report(s), %d bug(s) across agents (%d bridged into findings).",
                        len(reports),
                        sum(len(r.findings) for r in reports),
                        bridged,
                    )
        except Exception:
            log.exception("Agent phase failed — continuing without agent results.")

    # ── Phase: Persist final findings (post-LLM/PoC/agent enrichment) ─────────
    if assessment is not None and recorder.store is not None:
        from vuln_scanner.model import Waiver

        assessment.waivers = [Waiver(**row) for row in recorder.store.list_waivers()]
    if assessment is not None:
        recorder.record_assessment(assessment)

    # ── Phase: Report writing ─────────────────────────────────────────────────
    # If assembly failed but we have raw results, build a minimal partial report.
    if assessment is None and results:
        log.warning("Building partial report from %d raw result(s).", len(results))
        try:
            assessment = Assessment.from_results(
                results,
                metadata={
                    "scan_mode": config.scan.mode.value,
                    "timestamp": timestamp,
                    "partial": True,
                },
            )
        except Exception:
            log.exception("Could not build partial assessment — no report written.")

    report_paths: list[Path] = []
    if assessment is not None:
        for fmt in config.report.formats:
            ext = _REPORT_EXT.get(fmt, fmt.value)
            output_path = run_dir / f"report.{ext}"
            try:
                reporter = get_reporter(fmt, min_severity=config.report.min_severity)
                written = reporter.generate(assessment, output_path)
                report_paths.append(written)
                log.info("Report written: %s", written)
            except Exception:
                log.exception("Report generation failed for format '%s'.", fmt.value)
                exit_code = 1

        from vuln_scanner.reports.provenance import write_manifest

        artifacts = recorder.store.list_artifacts(run_id) if recorder.store is not None else []
        manifest = write_manifest(
            run_dir / "manifest.json",
            run_id=run_id,
            config=config,
            report_paths=report_paths,
            artifacts=artifacts,
        )
        log.info("Run manifest written: %s", manifest)

        from vuln_scanner.notify import send_notifications

        delivered = send_notifications(config.notifications, assessment, run_id)
        if delivered:
            log.info("Notifications delivered: %s", ", ".join(delivered))

    # ── DefectDojo push ───────────────────────────────────────────────────────
    try:
        DefectDojoClient(config.defectdojo).push(results)
    except Exception:
        log.exception("DefectDojo push failed.")

    recorder.finish(status="completed" if exit_code == 0 else "failed", exit_code=exit_code)
    recorder.close()

    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    main()
