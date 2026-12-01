from __future__ import annotations

import os
import platform
import shutil
from pathlib import Path

from fastapi import Body, FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import checks as chk
from .jobs import Job, JobError
from .models import AppConfig

STATIC = Path(__file__).resolve().parent / "static"
VERSION = "1.3.0"

app = FastAPI(title="Intune Packager", version=VERSION)


@app.exception_handler(JobError)
async def _job_error(_: Request, exc: JobError):
    return JSONResponse({"detail": str(exc), **exc.payload}, status_code=exc.status)


@app.get("/api/system")
def system():
    return {
        "version": VERSION,
        "platform": platform.system(),
        "powershell": chk._pwsh() is not None,
        "sandbox": os.name == "nt" and Path(os.environ.get("WINDIR", "C:\\Windows"),
                                            "System32", "WindowsSandbox.exe").exists(),
        "free_disk": shutil.disk_usage(Path(__file__).resolve().parent).free,
    }


SETTINGS_KEYS = {"theme": {"dark", "light"}}


def _settings_path() -> Path:
    from . import jobs
    return jobs.DATA_DIR / "settings.json"


@app.get("/api/settings")
def get_settings():
    import json
    try:
        return json.loads(_settings_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


@app.put("/api/settings")
def put_settings(body: dict = Body(...)):
    """Preferencias de la interfaz (la ventana de escritorio no conserva localStorage entre ejecuciones)."""
    import json
    current = get_settings()
    for key, allowed in SETTINGS_KEYS.items():
        if key in body and body[key] in allowed:
            current[key] = body[key]
    path = _settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(current), encoding="utf-8")
    return current


@app.get("/api/jobs")
def list_jobs():
    return Job.list_all()


@app.post("/api/jobs")
def create_job(files: list[UploadFile] = File(...), paths: list[str] | None = Form(None)):
    job = Job.create()
    try:
        for i, f in enumerate(files):
            rel = (paths[i] if paths and i < len(paths) and paths[i] else f.filename) or f"file{i}"
            job.add_file(rel, f.file)
        expanded = job.expand_zip_if_single()
        result = job.analyze()
    except Exception:
        job.delete()
        raise
    return {"id": job.id, "expanded_zip": expanded, **result}


@app.get("/api/jobs/{job_id}")
def get_job(job_id: str):
    return Job(job_id).state()


@app.delete("/api/jobs/{job_id}")
def delete_job(job_id: str):
    Job(job_id).delete()
    return {"ok": True}


@app.post("/api/jobs/{job_id}/files")
def add_files(job_id: str, files: list[UploadFile] = File(...), paths: list[str] | None = Form(None)):
    job = Job(job_id)
    for i, f in enumerate(files):
        rel = (paths[i] if paths and i < len(paths) and paths[i] else f.filename) or f"file{i}"
        job.add_file(rel, f.file)
    return {"files": job.files()}


@app.delete("/api/jobs/{job_id}/files")
def remove_file(job_id: str, path: str):
    job = Job(job_id)
    job.remove_file(path)
    return {"files": job.files()}


@app.post("/api/jobs/{job_id}/analyze")
def analyze(job_id: str, body: dict = Body(default={})):
    return Job(job_id).analyze(body.get("setup_file"))


@app.post("/api/jobs/{job_id}/extract-burn")
def extract_burn(job_id: str, body: dict = Body(default={})):
    return Job(job_id).extract_burn(body.get("package_id"))


@app.post("/api/jobs/{job_id}/commands")
def commands(job_id: str, cfg: AppConfig):
    return Job(job_id).commands(cfg)


@app.post("/api/jobs/{job_id}/preview")
def preview(job_id: str, cfg: AppConfig):
    return Job(job_id).preview(cfg)


@app.post("/api/jobs/{job_id}/checks")
def run_checks(job_id: str, cfg: AppConfig):
    return Job(job_id).run_checks(cfg)


@app.post("/api/jobs/{job_id}/icon")
def upload_icon(job_id: str, file: UploadFile = File(...)):
    Job(job_id).save_icon(file.file)
    return {"ok": True}


@app.get("/api/jobs/{job_id}/icon")
def get_icon(job_id: str):
    p = Job(job_id).dir / "icon.png"
    if not p.exists():
        raise JobError("Sin icono", 404)
    return FileResponse(p, media_type="image/png")


@app.post("/api/jobs/{job_id}/build")
def build(job_id: str, cfg: AppConfig):
    return Job(job_id).build(cfg)


@app.get("/api/jobs/{job_id}/download/{name}")
def download(job_id: str, name: str):
    p = Job(job_id).output_file(name)
    return FileResponse(p, filename=p.name, media_type="application/octet-stream")


@app.post("/api/jobs/{job_id}/sandbox")
def sandbox(job_id: str):
    return {"message": Job(job_id).launch_sandbox()}


@app.get("/api/jobs/{job_id}/sandbox")
def sandbox_status(job_id: str):
    return Job(job_id).sandbox_status()


@app.post("/api/jobs/{job_id}/sandbox/result")
def sandbox_result(job_id: str, file: UploadFile = File(...)):
    return {"result": Job(job_id).import_sandbox_result(file.file)}


app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
