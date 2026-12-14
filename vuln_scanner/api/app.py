"""Thin read-only FastAPI service over the SQLite run store."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query

from vuln_scanner.store import Store, open_store
from vuln_scanner.store.diff import diff_runs


def create_app(store: Store | str | Path) -> FastAPI:
    db = store if isinstance(store, Store) else open_store(store)
    app = FastAPI(title="vuln-scanner API", version="0.2.4")
    app.state.store = db

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/runs")
    def runs() -> list[dict]:
        return db.list_runs()

    @app.get("/runs/{run_id}")
    def run_detail(run_id: str) -> dict:
        try:
            run = db.get_run(run_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="run not found") from exc
        return {
            "run": run,
            "tools": len(db.list_tool_runs(run_id)),
            "findings": len(db.list_findings(run_id)),
            "artifacts": len(db.list_artifacts(run_id)),
        }

    @app.get("/runs/{run_id}/findings")
    def findings(run_id: str) -> list[dict]:
        return db.list_findings(run_id)

    @app.get("/runs/{run_id}/tools")
    def tools(run_id: str) -> list[dict]:
        return db.list_tool_runs(run_id)

    @app.get("/runs/{run_id}/artifacts")
    def artifacts(run_id: str) -> list[dict]:
        return db.list_artifacts(run_id)

    @app.get("/runs/{run_id}/manifest")
    def manifest(run_id: str) -> dict:
        try:
            run = db.get_run(run_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="run not found") from exc
        path = Path(run["report_dir"] or "") / "manifest.json"
        if not path.is_file():
            raise HTTPException(status_code=404, detail="manifest not found")
        return json.loads(path.read_text(encoding="utf-8"))

    @app.get("/waivers")
    def waivers(include_expired: bool = Query(False)) -> list[dict]:
        return db.list_waivers(include_expired=include_expired)

    @app.get("/diff")
    def diff(old: str, new: str) -> dict:
        try:
            return diff_runs(db, old, new).model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=f"run not found: {exc.args[0]}") from exc

    return app
