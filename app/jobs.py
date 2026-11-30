"""Gestión de trabajos de empaquetado en disco."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from . import checks as chk
from . import generator as gen
from .analyzers import analyze_file, pick_setup_file, sniff_type
from .intunewin import build_intunewin, verify_intunewin
from .models import AppConfig

DATA_DIR = Path(os.environ.get("INTUNE_PACKAGER_DATA", Path(__file__).resolve().parent.parent / "data"))
# Propiedades que un bundle pasa a su MSI y que no tienen sentido al desplegar el MSI solo
BUNDLE_ONLY_PROPS = {"ARPSYSTEMCOMPONENT", "BURNMSIINSTALL", "BURNMSIMODIFY", "BURNMSIREPAIR",
                     "BURNMSIUNINSTALL", "WIXBUNDLEORIGINALSOURCE", "MSIDISABLERMRESTART"}
JOB_ID_RE = re.compile(r"^[0-9a-f]{12}$")


def _link_or_copy(src, dst):
    """Enlace duro (instantáneo, sin duplicar GB en disco) o copia si no es posible."""
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def sandbox_running() -> bool:
    if os.name != "nt":
        return False
    try:
        out = subprocess.run(["tasklist", "/FI", "IMAGENAME eq WindowsSandbox*"], capture_output=True, text=True,
                             timeout=15, **chk.NO_WINDOW).stdout
        return "WindowsSandbox" in out
    except (OSError, subprocess.SubprocessError):
        return False


def normalize_test_result(raw: dict) -> dict:
    """Convierte el JSON de Test-Package.ps1 (claves PascalCase) a un formato estable."""
    def get(d, key, default=None):
        for k in (key, key[:1].upper() + key[1:]):
            if isinstance(d, dict) and k in d:
                return d[k]
        return default
    steps = get(raw, "steps") or []
    if isinstance(steps, dict):          # ConvertTo-Json de un único elemento
        steps = [steps]
    status = get(raw, "status")
    if status not in ("running", "passed", "failed"):
        raise ValueError("estado desconocido")
    procs = get(raw, "processes") or []
    if isinstance(procs, str):
        procs = [procs]
    result = {
        "status": status, "app": get(raw, "app", ""), "run_as": get(raw, "runAs", ""),
        "timeout_minutes": get(raw, "timeoutMinutes"), "computer": get(raw, "computer", ""),
        "started": get(raw, "started"), "updated": get(raw, "updated"), "current": get(raw, "current"),
        "verdict": get(raw, "verdict", ""), "hint": get(raw, "hint", ""), "processes": list(procs),
        "steps": [{"name": str(get(st, "name", "")), "ok": bool(get(st, "ok", False)),
                   "detail": str(get(st, "detail", "") or ""), "seconds": get(st, "seconds", 0)} for st in steps],
    }
    return result


class JobError(Exception):
    def __init__(self, message: str, status: int = 400, payload: dict | None = None):
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


def _clean_rel(rel: str) -> str:
    """Normaliza una ruta relativa y evita path traversal."""
    rel = rel.replace("\\", "/")
    parts = [p for p in PurePosixPath(rel).parts if p not in ("", ".", "..", "/")]
    parts = [re.sub(r'[<>:"|?*\x00-\x1f]', "_", p) for p in parts]
    if not parts:
        raise JobError("Nombre de fichero no válido")
    return "/".join(parts)


class Job:
    def __init__(self, job_id: str):
        if not JOB_ID_RE.match(job_id):
            raise JobError("Trabajo no válido", 404)
        self.id = job_id
        self.dir = DATA_DIR / "jobs" / job_id
        if not self.dir.is_dir():
            raise JobError("Trabajo no encontrado", 404)

    # ------------------------------------------------------------------ util
    @property
    def source(self) -> Path:
        return self.dir / "source"

    @property
    def output(self) -> Path:
        return self.dir / "output"

    @property
    def meta_path(self) -> Path:
        return self.dir / "job.json"

    def meta(self) -> dict:
        return json.loads(self.meta_path.read_text(encoding="utf-8"))

    def save(self, meta: dict) -> None:
        meta["updated"] = time.time()
        tmp = self.meta_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.meta_path)

    @classmethod
    def create(cls) -> "Job":
        job_id = uuid.uuid4().hex[:12]
        d = DATA_DIR / "jobs" / job_id
        (d / "source").mkdir(parents=True)
        (d / "job.json").write_text(json.dumps({"id": job_id, "created": time.time(), "status": "uploaded"}),
                                    encoding="utf-8")
        return cls(job_id)

    @staticmethod
    def list_all() -> list[dict]:
        root = DATA_DIR / "jobs"
        out = []
        if root.is_dir():
            for d in root.iterdir():
                try:
                    m = json.loads((d / "job.json").read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    continue
                out.append({k: m.get(k) for k in ("id", "created", "updated", "status")} | {
                    "name": (m.get("config") or {}).get("display_name") or (m.get("analysis") or {}).get("product_name"),
                    "version": (m.get("config") or {}).get("version"),
                    "type": (m.get("analysis") or {}).get("type_label"),
                    "score": (m.get("summary") or {}).get("score"),
                })
        return sorted(out, key=lambda x: x.get("created") or 0, reverse=True)

    def delete(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    # ------------------------------------------------------------------ ficheros
    def add_file(self, rel: str, stream) -> Path:
        rel = _clean_rel(rel)
        dest = self.source / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        with open(dest, "wb") as f:
            shutil.copyfileobj(stream, f, 4 * 1024 * 1024)
        return dest

    def expand_zip_if_single(self) -> bool:
        """Si solo se subió un ZIP (que no es MSIX), se usa su contenido como carpeta de origen."""
        files = [p for p in self.source.rglob("*") if p.is_file()]
        if len(files) != 1 or sniff_type(files[0]) != "zip":
            return False
        archive = files[0]
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                rel = _clean_rel(info.filename)
                dest = self.source / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        archive.unlink()
        # Si todo cuelga de una única carpeta raíz, la aplanamos
        entries = list(self.source.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            inner = entries[0]
            for child in inner.iterdir():
                shutil.move(str(child), self.source / child.name)
            inner.rmdir()
        return True

    def remove_file(self, rel: str) -> None:
        p = self.source / _clean_rel(rel)
        if p.is_file():
            p.unlink()

    def files(self) -> list[dict]:
        out = []
        for p in sorted(self.source.rglob("*")):
            if p.is_file():
                out.append({"path": p.relative_to(self.source).as_posix(), "size": p.stat().st_size,
                            "type": sniff_type(p)})
        return out

    # ------------------------------------------------------------------ flujo
    def state(self) -> dict:
        m = self.meta()
        m["files"] = self.files()
        return m

    def analyze(self, setup_file: str | None = None) -> dict:
        m = self.meta()
        if setup_file:
            rel = _clean_rel(setup_file)
        else:
            picked = pick_setup_file([p for p in self.source.rglob("*") if p.is_file()])
            if picked is None:
                raise JobError("No se ha encontrado ningún instalador en los ficheros subidos")
            rel = picked.relative_to(self.source).as_posix()
        path = self.source / rel
        if not path.is_file():
            raise JobError(f"No existe '{rel}'")
        analysis = analyze_file(path)
        config = gen.suggest_config(analysis, rel)
        # Diagnóstico inmediato con la configuración sugerida: ¿se puede subir a Intune tal cual?
        items = chk.run_checks(config, analysis, self.source)
        summary = chk.summarize(items)
        m.update({"setup_file": rel, "analysis": analysis, "config": config.model_dump(), "status": "analyzed",
                  "checks": items, "summary": summary})
        self.save(m)
        return {"analysis": analysis, "config": m["config"], "files": self.files(),
                "checks": items, "summary": summary}

    def _analysis(self) -> dict:
        m = self.meta()
        if "analysis" not in m:
            raise JobError("Primero analiza el instalador")
        return m["analysis"]

    def commands(self, cfg: AppConfig) -> dict:
        install, uninstall = gen.default_commands(cfg, self._analysis())
        return {"install_command": install, "uninstall_command": uninstall}

    def preview(self, cfg: AppConfig) -> dict:
        a = self._analysis()
        name = Path(cfg.setup_file).stem + ".intunewin"
        out = {}
        if cfg.use_wrapper:
            out["Install.ps1"] = gen.install_script(cfg, a)
            out["Uninstall.ps1"] = gen.uninstall_script(cfg, a)
        if cfg.detection.type == "script":
            out["Detect.ps1"] = gen.detection_script(cfg, a)
        out["Upload-ToIntune.ps1"] = gen.upload_script(cfg, a, name, (self.dir / "icon.png").exists())
        out["win32LobApp.json"] = gen.dumps(gen.graph_body(cfg, a, name))
        out["Test-Package.ps1"] = gen.sandbox_files(cfg, name)[1]
        return out

    def run_checks(self, cfg: AppConfig) -> dict:
        a = self._analysis()
        items = chk.run_checks(cfg, a, self.source)
        summary = chk.summarize(items)
        m = self.meta()
        m.update({"config": cfg.model_dump(), "checks": items, "summary": summary, "status": "checked"})
        self.save(m)
        return {"checks": items, "summary": summary}

    def save_icon(self, stream) -> None:
        data = stream.read(5 * 1024 * 1024 + 1)
        if len(data) > 5 * 1024 * 1024 or not data.startswith(b"\x89PNG"):
            raise JobError("El icono debe ser un PNG de menos de 5 MB")
        (self.dir / "icon.png").write_bytes(data)

    def build(self, cfg: AppConfig) -> dict:
        a = self._analysis()
        if self.output.exists():
            shutil.rmtree(self.output)
        staged = self.output / "source"
        shutil.copytree(self.source, staged, copy_function=_link_or_copy)
        if cfg.use_wrapper:
            for name, text in (("Install.ps1", gen.install_script(cfg, a)),
                               ("Uninstall.ps1", gen.uninstall_script(cfg, a))):
                target = staged / name
                target.unlink(missing_ok=True)  # rompe el enlace duro: nunca tocar el original
                target.write_text(text, encoding="utf-8-sig")

        items = chk.run_checks(cfg, a, staged)
        summary = chk.summarize(items)
        m = self.meta()
        m.update({"config": cfg.model_dump(), "checks": items, "summary": summary})
        if summary["blocking"]:
            m["status"] = "checked"
            self.save(m)
            shutil.rmtree(self.output, ignore_errors=True)
            raise JobError("Hay pruebas con error: corrígelas antes de empaquetar", 422,
                           {"checks": items, "summary": summary})

        t0 = time.time()
        msi_info = a if a.get("type") == "msi" else None
        pkg = build_intunewin(staged, cfg.setup_file, self.output, msi_info)
        verification = verify_intunewin(pkg, expected_setup=gen.win_path(cfg.setup_file))
        elapsed = time.time() - t0

        name = pkg.name
        has_icon = (self.dir / "icon.png").exists()
        if has_icon:
            shutil.copy(self.dir / "icon.png", self.output / "icon.png")
        if cfg.detection.type == "script":
            (self.output / "Detect.ps1").write_text(gen.detection_script(cfg, a), encoding="utf-8-sig")
        (self.output / "Upload-ToIntune.ps1").write_text(gen.upload_script(cfg, a, name, has_icon), encoding="utf-8-sig")
        (self.output / "win32LobApp.json").write_text(gen.dumps(gen.graph_body(cfg, a, name)), encoding="utf-8")
        wsb, test_ps1 = gen.sandbox_files(cfg, name)
        (self.output / "Test-InSandbox.wsb").write_text(
            wsb.replace("%PACKAGE_FOLDER%", str(self.output.resolve()) if os.name == "nt" else "C:\\IntunePackages\\"
                        + gen.safe_name(cfg.display_name)), encoding="utf-8")
        (self.output / "Test-Package.ps1").write_text(test_ps1, encoding="utf-8-sig")
        (self.output / "Start-SandboxTest.cmd").write_text(gen.SANDBOX_LAUNCHER.replace("\n", "\r\n"), encoding="ascii")
        (self.output / "README.md").write_text(gen.readme(cfg, a, name, items), encoding="utf-8")
        report = {"app": cfg.model_dump(), "analysis": a, "checks": items, "summary": summary,
                  "verification": verification, "intunewin": name, "built": time.time(),
                  "intunewin_size": pkg.stat().st_size, "build_seconds": round(elapsed, 2)}
        (self.output / "report.json").write_text(gen.dumps(report), encoding="utf-8")

        bundle = self.dir / f"{gen.safe_name(cfg.display_name)}_{gen.safe_name(cfg.version or 'pkg')}_Intune.zip"
        for old in self.dir.glob("*_Intune.zip"):
            old.unlink()
        with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
            for p in sorted(self.output.rglob("*")):
                rel = p.relative_to(self.output)
                if p.is_file() and rel.parts[0] != "source":
                    # el .intunewin ya está cifrado y no se comprime
                    ctype = zipfile.ZIP_STORED if p.suffix == ".intunewin" else zipfile.ZIP_DEFLATED
                    z.write(p, rel.as_posix(), compress_type=ctype)

        m.pop("sandbox", None)            # el resultado de una prueba anterior ya no vale
        m.pop("sandbox_started", None)
        m.update({"status": "built" if verification["ok"] else "verify_failed", "verification": verification,
                  "intunewin": name, "bundle": bundle.name, "intunewin_size": pkg.stat().st_size})
        self.save(m)
        return {"checks": items, "summary": summary, "verification": verification, "intunewin": name,
                "intunewin_size": pkg.stat().st_size, "bundle": bundle.name, "bundle_size": bundle.stat().st_size,
                "outputs": sorted(p.name for p in self.output.iterdir() if p.is_file()),
                "build_seconds": round(elapsed, 2)}

    def extract_burn(self, package_id: str | None = None) -> dict:
        """Sustituye un bundle WiX Burn por su instalador interno (MSI/EXE) y re-analiza."""
        from .analyzers.burn import BurnError, extract_package
        m = self.meta()
        a = m.get("analysis") or {}
        burn = a.get("burn") or {}
        if not burn.get("packages"):
            raise JobError("El instalador seleccionado no es un bundle WiX Burn legible")
        bundle_rel = m["setup_file"]
        bundle_path = self.source / bundle_rel
        pkg_id = package_id or burn.get("main_package")
        pkg = next((p for p in burn["packages"] if p["id"] == pkg_id), None)
        if pkg is None:
            raise JobError(f"El bundle no contiene el paquete '{pkg_id}'")
        if pkg["type"] not in ("msi", "exe"):
            raise JobError(f"El paquete '{pkg_id}' es de tipo {pkg['type']}: no se puede desplegar por separado")
        try:
            files = extract_package(bundle_path, burn, pkg_id, bundle_path.parent)
        except BurnError as exc:
            raise JobError(str(exc)) from exc
        bundle_path.unlink()
        setup_rel = files[0].relative_to(self.source).as_posix()
        self.analyze(setup_rel)

        m = self.meta()
        analysis = m["analysis"]
        cfg = AppConfig(**m["config"])
        props, excluded = [], []
        for p in pkg.get("msi_properties", []):
            if p["name"].upper() in BUNDLE_ONLY_PROPS:
                excluded.append(p["name"])
            else:
                props.append(p)
        if pkg["type"] == "msi" and props:
            extra = " ".join(f'{p["name"]}="{p["value"].rstrip(chr(92))}"' for p in props)
            cfg.install_args = f"{cfg.install_args} {extra}".strip()
        if pkg["type"] == "exe" and pkg.get("install_args"):
            cfg.install_args = pkg["install_args"]
            cfg.uninstall_args = pkg.get("uninstall_args") or cfg.uninstall_args
        if not cfg.publisher and burn.get("publisher"):
            cfg.publisher = burn["publisher"]
        if burn.get("name") and (not cfg.display_name or cfg.display_name == Path(setup_rel).stem):
            cfg.display_name = burn["name"]
        cfg.install_command, cfg.uninstall_command = gen.default_commands(cfg, analysis)
        analysis["extracted_from"] = {
            "bundle": bundle_rel, "bundle_name": burn.get("name"), "bundle_version": burn.get("version"),
            "package": pkg_id, "properties": props, "excluded_properties": excluded,
            "unresolved_properties": pkg.get("unresolved_properties", []),
            "skipped": [{"id": p["id"], "type": p["type"], "permanent": p["permanent"],
                         "file": p.get("setup_file", "")} for p in burn["packages"] if p["id"] != pkg_id],
        }
        items = chk.run_checks(cfg, analysis, self.source)
        summary = chk.summarize(items)
        m.update({"analysis": analysis, "config": cfg.model_dump(), "checks": items, "summary": summary})
        self.save(m)
        return {"analysis": analysis, "config": m["config"], "files": self.files(),
                "checks": items, "summary": summary}

    def output_file(self, name: str) -> Path:
        m = self.meta()
        if name == "bundle":
            p = self.dir / (m.get("bundle") or "")
        else:
            p = self.output / Path(name).name
        if not p.is_file():
            raise JobError("Fichero no disponible: genera primero el paquete", 404)
        return p

    # ------------------------------------------------------------------ prueba real de instalación
    @property
    def sandbox_result_path(self) -> Path:
        return self.output / "sandbox-result.json"

    def launch_sandbox(self) -> str:
        if os.name != "nt":
            raise JobError("Windows Sandbox solo está disponible al ejecutar la app en Windows")
        wsb = self.output / "Test-InSandbox.wsb"
        if not wsb.exists():
            raise JobError("Genera primero el paquete")
        if not Path(os.environ.get("WINDIR", "C:\\Windows"), "System32", "WindowsSandbox.exe").exists():
            raise JobError("Windows Sandbox no está habilitado en este equipo. Actívalo con: "
                           "Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All")
        if sandbox_running():
            raise JobError("Ya hay un Windows Sandbox abierto (Windows solo permite uno): ciérralo y vuelve a intentarlo")
        # La carpeta mapeada debe ser la de este paquete; se limpian resultados anteriores
        text = re.sub(r"<HostFolder>.*?</HostFolder>", f"<HostFolder>{self.output.resolve()}</HostFolder>",
                      wsb.read_text(encoding="utf-8"))
        wsb.write_text(text, encoding="utf-8")
        self.sandbox_result_path.unlink(missing_ok=True)
        shutil.rmtree(self.output / "sandbox-logs", ignore_errors=True)
        m = self.meta()
        m["sandbox_started"] = time.time()
        m.pop("sandbox", None)
        self.save(m)
        os.startfile(str(wsb))  # type: ignore[attr-defined]
        return "Windows Sandbox iniciado: la prueba arranca sola en cuanto se abre"

    def sandbox_status(self) -> dict:
        m = self.meta()
        raw = None
        if self.sandbox_result_path.is_file():
            try:
                raw = json.loads(self.sandbox_result_path.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                raw = None  # se está escribiendo en este momento
        result = normalize_test_result(raw) if raw else m.get("sandbox")
        if result and result["status"] in ("passed", "failed") and raw:
            m["sandbox"] = result
            self.save(m)
        return {"started": m.get("sandbox_started"), "result": result,
                "logs": (self.output / "sandbox-logs").is_dir()}

    def import_sandbox_result(self, stream) -> dict:
        data = stream.read(2 * 1024 * 1024 + 1)
        if len(data) > 2 * 1024 * 1024:
            raise JobError("El fichero es demasiado grande para ser un sandbox-result.json")
        try:
            raw = json.loads(data.decode("utf-8-sig"))
            result = normalize_test_result(raw)
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise JobError(f"No es un sandbox-result.json válido: {exc}") from exc
        m = self.meta()
        if result.get("app") and m.get("config") and result["app"] != m["config"].get("display_name"):
            result["warning"] = f"El resultado es de «{result['app']}», no de este paquete"
        m["sandbox"] = result
        self.save(m)
        return result
