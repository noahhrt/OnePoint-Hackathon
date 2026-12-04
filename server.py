"""Web API for the audit agent.

    POST /api/audits              body: a .zip (Content-Type: application/zip) or JSON {"git_url": "..."}
                                  query: ?model=...&llm=true|false  → {"id": ...}
    GET  /api/audits/{id}/events  Server-Sent Events: every phase, agent step, finding, then the report
    GET  /api/audits/{id}         status + report once finished
    GET  /api/audits/{id}/report.md | report.json   downloads
    GET  /api/models              installed Ollama models

Run:  uvicorn server:app --port 8000    (the built UI in frontend/dist is served at /)
"""
from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse, StreamingResponse

from auditor.agents import Auditor, Event
from auditor.config import load_config
from auditor.ollama_client import OllamaClient, OllamaError
from auditor.repo import Repo, RepoError, clone, extract_zip
from auditor.report import to_markdown

MAX_UPLOAD = 100 * 1024 * 1024
MAX_JOBS = 50

app = FastAPI(title="Auditor")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"], allow_methods=["GET", "POST"],
                   allow_headers=["Content-Type"])

config = load_config()
client = OllamaClient(config.host, config.timeout)
llm_lock = threading.Lock()  # one audit at a time talks to the model; the others wait their turn


@dataclass
class Job:
    id: str
    name: str
    status: str = "queued"  # queued | running | done | error
    events: list[dict] = field(default_factory=list)
    report: dict | None = None
    error: str | None = None
    created: float = field(default_factory=time.time)
    cond: threading.Condition = field(default_factory=threading.Condition)

    def push(self, event: dict):
        with self.cond:
            self.events.append(event)
            self.cond.notify_all()


jobs: dict[str, Job] = {}


def _run(job: Job, source: dict, workdir: Path, model: str | None, llm: bool):
    try:
        job.push({"type": "phase", "phase": "fetch", "message": "Récupération du dépôt"})
        if "zip" in source:
            root = extract_zip(source["zip"], workdir / "repo")
        else:
            root = clone(source["git_url"], workdir / "repo")
        repo = Repo.load(root)
        cfg = load_config(model=model)
        cfg.llm = llm
        if llm and not llm_lock.acquire(blocking=False):
            job.push({"type": "phase", "phase": "queued", "message": "En attente : un autre audit utilise le modèle"})
            llm_lock.acquire()
        job.status = "running"
        try:
            for event in Auditor(repo, cfg, client, name=job.name).run():
                if event.type == "report":
                    job.report = event.data["report"]
                job.push(event.to_dict())
        finally:
            if llm:
                llm_lock.release()
        job.status = "done"
    except RepoError as e:
        job.status, job.error = "error", str(e)
    except Exception as e:  # report anything else to the UI rather than dying silently
        job.status, job.error = "error", f"Erreur interne : {e}"
    finally:
        if job.error:
            job.push({"type": "error", "message": job.error})
        job.push({"type": "end", "status": job.status})
        shutil.rmtree(workdir, ignore_errors=True)  # the uploaded code is not kept


def _prune():
    if len(jobs) >= MAX_JOBS:
        for old in sorted(jobs.values(), key=lambda j: j.created)[: len(jobs) - MAX_JOBS + 1]:
            if old.status in {"done", "error"}:
                jobs.pop(old.id, None)


@app.post("/api/audits")
async def create_audit(request: Request, model: str | None = None, llm: bool = True, name: str | None = None):
    workdir = Path(tempfile.mkdtemp(prefix="auditor-"))
    ctype = request.headers.get("content-type", "")
    try:
        if ctype.startswith("application/json"):
            body = await request.json()
            url = str(body.get("git_url", "")).strip()
            if not url:
                raise HTTPException(400, "git_url manquant")
            source = {"git_url": url}
            name = name or url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
        else:
            archive = workdir / "upload.zip"
            size = 0
            with open(archive, "wb") as out:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        raise HTTPException(413, f"Archive trop lourde (max {MAX_UPLOAD // 2**20} Mo)")
                    out.write(chunk)
            if size == 0:
                raise HTTPException(400, "Archive vide")
            source = {"zip": archive}
            name = (name or "dépôt").removesuffix(".zip")
    except HTTPException:
        shutil.rmtree(workdir, ignore_errors=True)
        raise
    _prune()
    job = Job(uuid.uuid4().hex[:12], name[:100])
    jobs[job.id] = job
    threading.Thread(target=_run, args=(job, source, workdir, model, llm), daemon=True).start()
    return {"id": job.id, "name": job.name}


def _job(job_id: str) -> Job:
    job = jobs.get(job_id)
    if job is None:
        raise HTTPException(404, "Audit inconnu")
    return job


@app.get("/api/audits/{job_id}/events")
async def audit_events(job_id: str, request: Request):
    job = _job(job_id)

    def wait(index: int):
        with job.cond:
            job.cond.wait_for(lambda: len(job.events) > index, timeout=15)
            return job.events[index:]

    async def stream():
        index = 0
        while True:
            if await request.is_disconnected():
                return
            new = await asyncio.to_thread(wait, index)
            if not new:
                yield ": keep-alive\n\n"
                continue
            for event in new:
                yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
                if event["type"] == "end":
                    return
            index += len(new)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.get("/api/audits/{job_id}")
def audit_status(job_id: str):
    job = _job(job_id)
    return {"id": job.id, "name": job.name, "status": job.status, "error": job.error, "report": job.report}


@app.get("/api/audits/{job_id}/report.md")
def report_markdown(job_id: str):
    job = _job(job_id)
    if not job.report:
        raise HTTPException(409, "Rapport pas encore prêt")
    return PlainTextResponse(to_markdown(job.report), media_type="text/markdown; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="audit-{job.id}.md"'})


@app.get("/api/audits/{job_id}/report.json")
def report_json(job_id: str):
    job = _job(job_id)
    if not job.report:
        raise HTTPException(409, "Rapport pas encore prêt")
    return PlainTextResponse(json.dumps(job.report, ensure_ascii=False, indent=2), media_type="application/json",
                             headers={"Content-Disposition": f'attachment; filename="audit-{job.id}.json"'})


@app.get("/api/models")
def models():
    try:
        return {"models": client.list_models(), "default": config.model, "available": True}
    except OllamaError as e:
        return {"models": [], "default": config.model, "available": False, "error": str(e)}


DIST = Path(__file__).parent / "frontend" / "dist"


@app.get("/{path:path}", include_in_schema=False)
def ui(path: str):
    """Serve the built web UI (npm run build), so the demo is a single command."""
    if not DIST.is_dir():
        raise HTTPException(404, "Interface non construite : cd frontend && npm install && npm run build "
                                 "(ou npm run dev sur http://localhost:5173)")
    target = (DIST / path).resolve()
    if path and target.is_file() and target.is_relative_to(DIST.resolve()):
        return FileResponse(target)
    return FileResponse(DIST / "index.html")
