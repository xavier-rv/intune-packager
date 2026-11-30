"""Batería de pruebas previas al empaquetado (pre-flight).

Cada prueba devuelve: id, categoría, nombre, estado (pass | warn | fail | info) y detalle.
Un solo 'fail' bloquea la generación del paquete.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from .models import AppConfig

INTUNE_MAX_BYTES = 30 * 1024 ** 3          # límite de Intune para Win32 (30 GB)
LARGE_WARN_BYTES = 8 * 1024 ** 3
MAX_CMD_LEN = 1024                         # límite del campo de comando en Intune
MAX_PATH = 260
GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
VERSION_RE = re.compile(r"^\d+(\.\d+){0,3}$")
BAD_NAME_CHARS = re.compile(r'[<>:"|?*\x00-\x1f%&^!]')
HIVES = ("HKEY_LOCAL_MACHINE\\", "HKEY_CURRENT_USER\\", "HKLM\\", "HKCU\\")
CONTENT_LOG_BLOCKLIST = (".pfx", ".pem", ".key", ".kdbx", ".env")
SUPPORTED_SETUP = ("exe", "msi", "msp", "msix", "ps1", "cmd", "vbs", "reg")


# En Windows, evitar que cada llamada a PowerShell abra una ventana de consola
NO_WINDOW = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}


class CheckList:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, cid: str, category: str, name: str, status: str, detail: str = ""):
        self.items.append({"id": cid, "category": category, "name": name,
                           "status": status, "detail": detail})

    def ok(self, cid, cat, name, cond, detail_ok="", detail_bad="", bad="fail"):
        self.add(cid, cat, name, "pass" if cond else bad, detail_ok if cond else detail_bad)


def _human(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def run_checks(cfg: AppConfig, analysis: dict, source: Path) -> list[dict]:
    c = CheckList()
    kind = analysis.get("type")
    setup_path = source / cfg.setup_file

    # ---------------------------------------------------------------- Fichero
    c.ok("file.exists", "Fichero", "El fichero de instalación existe en el paquete",
         setup_path.is_file(), cfg.setup_file, f"No se encuentra '{cfg.setup_file}'")
    c.ok("file.type", "Fichero", "Tipo de instalador soportado", kind in SUPPORTED_SETUP,
         analysis.get("type_label", kind), f"Tipo '{kind}' no reconocido como instalador")
    c.ok("file.parse", "Fichero", "Estructura interna del instalador válida",
         analysis.get("parse_ok", False), "Cabeceras y metadatos leídos correctamente",
         analysis.get("parse_error", "No se pudo leer"))
    size = analysis.get("size", 0)
    c.ok("file.notempty", "Fichero", "El instalador no está vacío", size > 0, _human(size), "0 bytes")

    files = [p for p in source.rglob("*") if p.is_file()]
    total = sum(p.stat().st_size for p in files)
    if total > INTUNE_MAX_BYTES:
        c.add("pkg.size", "Paquete", "Tamaño dentro del límite de Intune (30 GB)", "fail", _human(total))
    elif total > LARGE_WARN_BYTES:
        c.add("pkg.size", "Paquete", "Tamaño dentro del límite de Intune (30 GB)", "warn",
              f"{_human(total)}: la descarga en los equipos será lenta; considera Delivery Optimization")
    else:
        c.add("pkg.size", "Paquete", "Tamaño dentro del límite de Intune (30 GB)", "pass",
              f"{_human(total)} en {len(files)} ficheros")

    long_paths = [p for p in files if len("C:\\Windows\\IMECache\\00000000-0000-0000-0000-000000000000_1\\"
                                          + str(p.relative_to(source))) >= MAX_PATH]
    c.ok("pkg.paths", "Paquete", "Rutas por debajo de MAX_PATH (260) en la caché de Intune",
         not long_paths, "Todas las rutas son válidas",
         f"{len(long_paths)} rutas demasiado largas, p. ej. {long_paths[0].relative_to(source) if long_paths else ''}")
    bad_names = [p.name for p in files if BAD_NAME_CHARS.search(p.name)]
    c.ok("pkg.names", "Paquete", "Nombres de fichero sin caracteres problemáticos", not bad_names,
         "OK", "Renombra: " + ", ".join(bad_names[:5]), bad="warn")
    secrets = [p.name for p in files if p.suffix.lower() in CONTENT_LOG_BLOCKLIST]
    c.ok("pkg.secrets", "Seguridad", "Sin certificados ni secretos incluidos por error", not secrets,
         "No se han encontrado", "Revisa: " + ", ".join(secrets[:5]), bad="warn")
    nested = [p.name for p in files if p.suffix.lower() in (".zip", ".7z", ".rar", ".cab") and p != setup_path]
    if nested:
        c.add("pkg.nested", "Paquete", "Archivos comprimidos anidados", "info",
              "El instalador deberá extraerlos: " + ", ".join(nested[:5]))

    # ---------------------------------------------------------------- Seguridad
    if kind == "exe":
        sig = analysis.get("signature") or {}
        if sig.get("signed"):
            c.add("sec.signature", "Seguridad", "Firma digital Authenticode", "pass",
                  f"Firmado por {sig.get('signer') or '¿?'} (emisor {sig.get('issuer') or '¿?'})")
        else:
            c.add("sec.signature", "Seguridad", "Firma digital Authenticode", "warn",
                  "Ejecutable sin firmar: SmartScreen/AppLocker/WDAC pueden bloquearlo")
        win = windows_signature_status(setup_path)
        if win:
            c.add("sec.signature.win", "Seguridad", "Validación de firma con Windows",
                  "pass" if win == "Valid" else "warn", win)
        if analysis.get("is_dll"):
            c.add("file.dll", "Fichero", "El fichero es ejecutable (no DLL)", "fail", "Es una DLL")
    if kind == "ps1":
        c.ok("sec.ps1sig", "Seguridad", "Script PowerShell firmado", analysis.get("signed", False),
             "Contiene bloque de firma", "Sin firmar: se ejecutará con -ExecutionPolicy Bypass", bad="info")
    c.add("sec.hash", "Seguridad", "Huella SHA-256 registrada", "info", analysis.get("sha256", ""))

    # ---------------------------------------------------------------- Metadatos
    c.ok("meta.name", "Metadatos", "Nombre de la aplicación", bool(cfg.display_name.strip()),
         cfg.display_name, "El nombre es obligatorio en Intune")
    c.ok("meta.publisher", "Metadatos", "Editor (Publisher)", bool(cfg.publisher.strip()),
         cfg.publisher, "El editor es obligatorio en Intune")
    c.ok("meta.description", "Metadatos", "Descripción", bool(cfg.description.strip()),
         "OK", "La descripción es obligatoria en Intune")
    c.ok("meta.version", "Metadatos", "Formato de versión", bool(VERSION_RE.match(cfg.version or "")),
         cfg.version, f"'{cfg.version}' no es una versión numérica (x.y.z.w)", bad="warn")
    if analysis.get("product_version") and cfg.version and analysis["product_version"] != cfg.version:
        c.add("meta.version.match", "Metadatos", "Versión coincide con el instalador", "warn",
              f"Configurada {cfg.version} / instalador {analysis['product_version']}")

    # ---------------------------------------------------------------- Comandos
    for cid, label, cmd in (("cmd.install", "Comando de instalación", cfg.install_command),
                            ("cmd.uninstall", "Comando de desinstalación", cfg.uninstall_command)):
        if not cmd.strip():
            c.add(cid, "Comandos", f"{label} definido", "fail", "Obligatorio en Intune")
        elif len(cmd) > MAX_CMD_LEN:
            c.add(cid, "Comandos", f"{label} definido", "fail", f"{len(cmd)} caracteres (máx. {MAX_CMD_LEN})")
        else:
            c.add(cid, "Comandos", f"{label} definido", "pass", cmd)
    if cfg.use_wrapper:
        c.ok("cmd.wrapper", "Comandos", "El comando invoca el wrapper PowerShell",
             "Install.ps1" in cfg.install_command, "Install.ps1", "El comando no ejecuta Install.ps1", bad="warn")
    else:
        setup_name = Path(cfg.setup_file).name.lower()
        c.ok("cmd.references", "Comandos", "El comando referencia al instalador",
             setup_name in cfg.install_command.lower(), setup_name,
             f"'{setup_name}' no aparece en el comando", bad="warn")
    if kind == "exe":
        fw = analysis.get("framework")
        if fw:
            c.add("cmd.silent", "Comandos", "Parámetros silenciosos conocidos", "pass",
                  f"{fw['name']}: {fw['silent_install']}")
        elif cfg.install_args.strip():
            c.add("cmd.silent", "Comandos", "Parámetros silenciosos conocidos", "warn",
                  f"Framework no identificado; se usará '{cfg.install_args}'. Verifícalo en el Sandbox")
        else:
            c.add("cmd.silent", "Comandos", "Parámetros silenciosos conocidos", "fail",
                  "Framework no identificado y sin parámetros: la instalación podría quedarse esperando")
        if analysis.get("execution_level") == "requireAdministrator" and cfg.install_context == "user":
            c.add("cmd.elevation", "Comandos", "Elevación compatible con el contexto", "fail",
                  "El EXE requiere administrador pero se instalará en contexto de usuario")
    # Con wrapper, los parámetros del MSI están en install_args; sin él, en el comando
    msi_text = (cfg.install_args if cfg.use_wrapper else cfg.install_command) if kind in ("msi", "msp") else ""
    if kind in ("msi", "msp"):
        c.ok("cmd.msi.quiet", "Comandos", "msiexec en modo silencioso",
             re.search(r"/q(n|b-?|uiet)?\b", msi_text, re.I) is not None,
             "Incluye /qn", "Falta /qn: aparecerá la interfaz del MSI y se quedará esperando")
    if kind in ("msi", "msp") and "norestart" not in msi_text.lower() and cfg.restart_behavior == "suppress":
        c.add("cmd.norestart", "Comandos", "Reinicio suprimido", "warn",
              "Añade /norestart para que el MSI no reinicie el equipo")
    burn = analysis.get("burn") or {}
    if burn.get("packages"):
        main = next((p for p in burn["packages"] if p["id"] == burn.get("main_package")), None)
        inner = f"«{main['id']}» ({main['type'].upper()})" if main else "su instalador interno"
        if burn.get("managed_ba"):
            c.add("burn.ba", "Comandos", "El asistente del instalador respeta el modo silencioso", "warn",
                  "Es un bundle WiX Burn con asistente .NET propio: puede ignorar /quiet y quedarse esperando "
                  f"(p. ej. a aceptar la licencia). Recomendado: «Extraer instalador interno» y desplegar {inner}")
        else:
            c.add("burn.info", "Comandos", "Bundle WiX Burn", "info",
                  f"{len(burn['packages'])} paquetes en la cadena; principal: {inner}")
    elif burn.get("error"):
        c.add("burn.error", "Fichero", "Lectura del bundle WiX Burn", "info", burn["error"])
    ext = analysis.get("extracted_from")
    if ext:
        prereq = ", ".join(s["id"] for s in ext.get("skipped", [])) or "ninguno"
        c.add("burn.extracted", "Paquete", "Instalador interno extraído del bundle", "info",
              f"De {ext['bundle']} se despliega «{ext['package']}» directamente. "
              f"No incluidos (comprueba que los equipos ya los tienen o añádelos como dependencias en Intune): {prereq}")
        if ext.get("unresolved_properties"):
            c.add("burn.props", "Comandos", "Propiedades del bundle no aplicadas", "warn",
                  "Dependían de valores que solo conoce el asistente: " + ", ".join(ext["unresolved_properties"]))
    # ---------------------------------------------------------------- Límites de tiempo
    if cfg.use_wrapper:
        margin = cfg.max_runtime - cfg.install_timeout
        if margin <= 0:
            c.add("timeout.order", "Límite de tiempo", "Límite del wrapper menor que el de Intune", "fail",
                  f"Wrapper {cfg.install_timeout} min ≥ Intune {cfg.max_runtime} min: Intune cortaría antes "
                  "y no quedaría diagnóstico. Baja el límite del wrapper o sube el tiempo máximo")
        elif margin < 5:
            c.add("timeout.order", "Límite de tiempo", "Límite del wrapper menor que el de Intune", "warn",
                  f"Solo {margin} min de margen: deja al menos 5 para que el wrapper registre el diagnóstico")
        else:
            c.add("timeout.order", "Límite de tiempo", "Límite del wrapper menor que el de Intune", "pass",
                  f"El wrapper corta a los {cfg.install_timeout} min con diagnóstico; Intune, a los {cfg.max_runtime}")
    else:
        c.add("timeout.order", "Límite de tiempo", "Límite de tiempo con diagnóstico", "warn",
              f"Sin wrapper, el único límite es el de Intune ({cfg.max_runtime} min): si el instalador se cuelga "
              "no quedará registro de por qué. Activa el wrapper PowerShell")
    if cfg.max_runtime > 120:
        c.add("timeout.long", "Límite de tiempo", "Tiempo máximo razonable", "warn",
              f"{cfg.max_runtime} min: si se cuelga, el equipo tardará mucho en informar del fallo")

    if kind == "msix":
        c.add("cmd.msix", "Comandos", "Alternativa nativa para MSIX", "info",
              "Intune admite MSIX como 'Aplicación de línea de negocio' sin .intunewin; "
              "este paquete lo aprovisiona con Add-AppxProvisionedPackage")

    # ---------------------------------------------------------------- Contexto
    if kind == "msi":
        ctx = analysis.get("execution_context")
        if ctx == "User" and cfg.install_context == "system":
            c.add("ctx.msi", "Contexto", "Contexto MSI coherente", "warn",
                  "El MSI es por usuario (ALLUSERS vacío) pero se instalará como Sistema")
        elif ctx == "System" and cfg.install_context == "user":
            c.add("ctx.msi", "Contexto", "Contexto MSI coherente", "fail",
                  "El MSI es por equipo (ALLUSERS=1) y requiere contexto Sistema")
        else:
            c.add("ctx.msi", "Contexto", "Contexto MSI coherente", "pass", f"MSI: {ctx} / Intune: {cfg.install_context}")
        if analysis.get("requires_reboot") and cfg.restart_behavior == "suppress":
            c.add("ctx.reboot", "Contexto", "Reinicio requerido por el MSI", "warn",
                  "El MSI fuerza/planifica reinicio; usa 'basedOnReturnCode'")
    if kind == "msix" and cfg.install_context == "user":
        c.add("ctx.msix", "Contexto", "Aprovisionamiento MSIX", "fail",
              "Add-AppxProvisionedPackage requiere contexto Sistema")

    # ---------------------------------------------------------------- Arquitectura
    arch = analysis.get("architecture", "neutral")
    if arch == "x64" and cfg.architecture in ("x86",):
        c.add("arch", "Requisitos", "Arquitectura compatible", "fail",
              "Instalador de 64 bits con requisito solo x86")
    elif arch == "arm64" and cfg.architecture not in ("arm64", "all"):
        c.add("arch", "Requisitos", "Arquitectura compatible", "fail", "Instalador ARM64 sin requisito ARM64")
    elif arch == "x64" and cfg.architecture in ("x64x86", "all") and kind == "msi":
        c.add("arch", "Requisitos", "Arquitectura compatible", "warn",
              "MSI x64 dirigido también a equipos x86: fallará en ellos")
    else:
        c.add("arch", "Requisitos", "Arquitectura compatible", "pass", f"Instalador {arch} / requisito {cfg.architecture}")
    if cfg.min_disk_mb is not None and cfg.min_disk_mb * 1024 * 1024 < total:
        c.add("req.disk", "Requisitos", "Espacio en disco mínimo", "warn",
              f"{cfg.min_disk_mb} MB es menor que el propio paquete ({_human(total)})")

    # ---------------------------------------------------------------- Detección
    d = cfg.detection
    if d.type == "msi":
        c.ok("det.msi", "Detección", "Código de producto MSI con formato GUID",
             bool(GUID_RE.match(d.product_code)), d.product_code, f"'{d.product_code}' no es un GUID {{...}}")
        if analysis.get("product_code") and d.product_code and d.product_code.upper() != analysis["product_code"].upper():
            c.add("det.msi.match", "Detección", "Código de producto coincide con el MSI", "warn",
                  f"El MSI tiene {analysis['product_code']}")
        if kind != "msi":
            c.add("det.msi.kind", "Detección", "Regla MSI con instalador no MSI", "info",
                  "Asegúrate de que el EXE instala ese MSI internamente")
    elif d.type == "file":
        c.ok("det.file.path", "Detección", "Ruta de detección", bool(d.path.strip()) and
             (re.match(r"^[A-Za-z]:\\", d.path) or d.path.startswith("%")),
             d.path, "Debe ser absoluta (C:\\...) o con variable (%ProgramFiles%)")
        c.ok("det.file.name", "Detección", "Fichero o carpeta a detectar", bool(d.file_or_folder.strip()),
             d.file_or_folder, "Obligatorio")
        if d.file_detection == "version":
            c.ok("det.file.ver", "Detección", "Versión de fichero válida", bool(VERSION_RE.match(d.file_version)),
                 d.file_version, "Versión no válida")
    elif d.type == "registry":
        c.ok("det.reg.hive", "Detección", "Clave de registro con raíz válida",
             d.key_path.upper().startswith(HIVES), d.key_path, "Debe empezar por HKEY_LOCAL_MACHINE\\ o HKEY_CURRENT_USER\\")
        if d.key_path.upper().startswith(("HKEY_CURRENT_USER", "HKCU")) and cfg.install_context == "system":
            c.add("det.reg.ctx", "Detección", "Rama de registro coherente con el contexto", "warn",
                  "HKCU en contexto Sistema se evalúa sobre el perfil SYSTEM")
        if d.registry_detection in ("string", "version", "integer"):
            c.ok("det.reg.val", "Detección", "Valor de comparación definido", bool(d.registry_value and d.value_name),
                 f"{d.value_name} = {d.registry_value}", "Faltan nombre o valor")
    else:
        c.ok("det.script", "Detección", "Script de detección con criterio",
             bool(d.script.strip() or d.display_name_match.strip()),
             d.display_name_match or "Script personalizado", "Indica el patrón de DisplayName o un script")
        if d.display_name_match.strip() in ("*", "**"):
            c.add("det.script.wild", "Detección", "Patrón de detección específico", "fail",
                  "El patrón '*' detectaría cualquier aplicación")
        if d.script.strip():
            c.ok("det.script.exit", "Detección", "El script devuelve exit 0 y escribe en STDOUT",
                 "exit 0" in d.script.lower() and re.search(r"write-(output|host)", d.script, re.I) is not None,
                 "OK", "Intune exige STDOUT no vacío y código 0 para 'instalado'", bad="warn")

    # ---------------------------------------------------------------- Códigos de retorno
    codes = {r.code: r.type for r in cfg.return_codes}
    c.ok("rc.success", "Códigos", "Código 0 = éxito", codes.get(0) == "success", "OK", "Falta 0 como éxito")
    c.ok("rc.reboot", "Códigos", "Código 3010 = reinicio suave", codes.get(3010) == "softReboot", "OK",
         "Recomendado para MSI/instaladores Windows", bad="warn")
    c.ok("rc.unique", "Códigos", "Códigos de retorno sin duplicados",
         len(codes) == len(cfg.return_codes), "OK", "Hay códigos repetidos")

    # ---------------------------------------------------------------- Scripts PowerShell
    ps = powershell_syntax(cfg, analysis)
    if ps is not None:
        c.add("ps.syntax", "Scripts", "Sintaxis de los scripts PowerShell generados",
              "pass" if not ps else "fail", "Sin errores de análisis" if not ps else "; ".join(ps[:3]))
    else:
        c.add("ps.syntax", "Scripts", "Sintaxis de los scripts PowerShell generados", "info",
              "PowerShell no disponible en este equipo: análisis omitido")
    return c.items


def summarize(items: list[dict]) -> dict:
    s = {k: sum(1 for i in items if i["status"] == k) for k in ("pass", "warn", "fail", "info")}
    s["blocking"] = s["fail"] > 0
    s["score"] = round(100 * s["pass"] / max(1, s["pass"] + s["warn"] + s["fail"]))
    s["verdict"] = "no_apto" if s["fail"] else ("apto_con_avisos" if s["warn"] else "apto")
    s["can_upload"] = not s["fail"]
    s["blockers"] = [{"name": i["name"], "detail": i["detail"]} for i in items if i["status"] == "fail"]
    s["warnings"] = [{"name": i["name"], "detail": i["detail"]} for i in items if i["status"] == "warn"]
    return s


def _pwsh() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def powershell_syntax(cfg: AppConfig, analysis: dict) -> list[str] | None:
    exe = _pwsh()
    if not exe:
        return None
    from . import generator as g

    scripts = {"Detect.ps1": g.detection_script(cfg, analysis)}
    if cfg.use_wrapper:
        scripts["Install.ps1"] = g.install_script(cfg, analysis)
        scripts["Uninstall.ps1"] = g.uninstall_script(cfg, analysis)
    scripts["Upload-ToIntune.ps1"] = g.upload_script(cfg, analysis, "x.intunewin", False)
    scripts["Test-Package.ps1"] = g.sandbox_files(cfg, "x.intunewin")[1]
    errors: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in scripts.items():
            p = Path(tmp) / name
            p.write_text(text, encoding="utf-8-sig")
        checker = Path(tmp) / "_checker"
        checker.mkdir()
        (checker / "parse.ps1").write_text(
            "param($Dir)\n"
            "Get-ChildItem -LiteralPath $Dir -Filter *.ps1 | ForEach-Object {\n"
            "  $t = $null; $er = $null\n"
            "  [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$er)\n"
            "  foreach ($x in $er) { '{0}:{1}: {2}' -f $_.Name, $x.Extent.StartLineNumber, $x.Message }\n"
            "}\n", encoding="utf-8")
        try:
            out = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                                  "-File", str(checker / "parse.ps1"), tmp],
                                 capture_output=True, text=True, timeout=60, **NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            return None
        errors = [ln for ln in out.stdout.splitlines() if ln.strip()]
    return errors


def windows_signature_status(path: Path) -> str | None:
    if os.name != "nt" or not path.is_file():
        return None
    exe = _pwsh()
    if not exe:
        return None
    try:
        lit = str(path).replace("'", "''")
        out = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command",
                              f"(Get-AuthenticodeSignature -LiteralPath '{lit}').Status.ToString()"],
                             capture_output=True, text=True, timeout=30, **NO_WINDOW)
        return out.stdout.strip() or None
    except (OSError, subprocess.TimeoutExpired):
        return None
