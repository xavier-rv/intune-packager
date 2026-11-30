"""Genera la configuración sugerida, los scripts (instalación, desinstalación,
detección, prueba en Sandbox, subida a Intune) y el JSON de Graph."""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path, PureWindowsPath

from .models import AppConfig, DetectionRule

UNINSTALL_KEYS = [
    r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
    r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
]
MARKER_KEY = r"SOFTWARE\IntunePackager\Apps"
SCRIPT_TYPES = ("ps1", "cmd", "vbs", "reg")

OS_RELEASES = {
    "W10_1809": "1809", "W10_1909": "1909", "W10_2004": "2004", "W10_20H2": "2H20",
    "W10_21H1": "21H1", "W10_21H2": "21H2", "W10_22H2": "22H2",
    "W11_21H2": "W11_21H2", "W11_22H2": "W11_22H2", "W11_23H2": "W11_23H2", "W11_24H2": "W11_24H2",
}


def safe_name(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return s[:60] or "App"


def ps_quote(s: str) -> str:
    """Cadena literal PowerShell entre comillas simples."""
    return "'" + (s or "").replace("'", "''") + "'"


def ps_comment(s: str) -> str:
    """Texto seguro dentro de un comentario PowerShell: sin delimitadores de bloque ni saltos de línea."""
    s = re.sub(r"[\r\n\u0085\u2028\u2029]+", " ", s or "")
    return s.replace("#>", "# >").replace("<#", "< #")


def win_path(rel: str) -> str:
    return str(PureWindowsPath(rel))


def guess_display_match(name: str) -> str:
    """Patrón -like a partir del nombre, sin números de versión ni arquitectura."""
    base = re.sub(r"\b(v?\d+(\.\d+)+|x64|x86|amd64|arm64|64-bit|32-bit|setup|installer)\b", "",
                  name, flags=re.I)
    base = re.sub(r"\s{2,}", " ", base).strip(" -_.()")
    return (base or name).strip() + "*"


# --------------------------------------------------------------------------- sugerencia

def suggest_config(analysis: dict, setup_rel: str) -> AppConfig:
    kind = analysis.get("type")
    name = (analysis.get("product_name") or Path(setup_rel).stem).strip()
    version = (analysis.get("product_version") or "").strip()
    publisher = (analysis.get("manufacturer") or "").strip()
    arch = analysis.get("architecture", "neutral")
    architecture = {"x64": "x64", "arm64": "arm64", "x86": "x64x86"}.get(arch, "x64x86")

    cfg = AppConfig(setup_file=setup_rel, display_name=name, publisher=publisher, version=version,
                    description=analysis.get("description") or f"{name} {version}".strip(),
                    architecture=architecture)
    fw = analysis.get("framework") or {}
    match = guess_display_match(name)

    if kind == "msi":
        cfg.use_wrapper = True   # wrapper siempre: límite de tiempo, log y diagnóstico de cuelgues
        cfg.install_args = "/qn /norestart"
        cfg.detection = DetectionRule(type="msi", product_code=analysis.get("product_code", ""),
                                      product_version=version,
                                      version_operator="greaterThanOrEqual" if version else "notConfigured")
        if analysis.get("execution_context") == "User":
            cfg.install_context = "user"
    elif kind == "exe":
        cfg.use_wrapper = True
        cfg.install_args = fw.get("silent_install", "/S")
        cfg.uninstall_args = fw.get("silent_uninstall", "/S")
        cfg.detection = DetectionRule(type="script", display_name_match=match, product_version=version,
                                      version_operator="greaterThanOrEqual" if version else "notConfigured")
    elif kind == "msix":
        cfg.use_wrapper = True
        cfg.detection = DetectionRule(type="script", display_name_match=analysis.get("identity_name", name),
                                      product_version=version)
    elif kind == "msp":
        cfg.use_wrapper = True
        cfg.install_args = "/qn /norestart"
        cfg.detection = DetectionRule(type="registry",
                                      key_path=f"HKEY_LOCAL_MACHINE\\{MARKER_KEY}\\{safe_name(name)}",
                                      value_name="Version", registry_detection="exists")
    else:  # scripts y otros
        cfg.use_wrapper = True
        hive = "HKEY_LOCAL_MACHINE"
        cfg.detection = DetectionRule(type="registry",
                                      key_path=f"{hive}\\{MARKER_KEY}\\{safe_name(name)}",
                                      value_name="Version", registry_detection="exists")
    cfg.install_command, cfg.uninstall_command = default_commands(cfg, analysis)
    return cfg


def default_commands(cfg: AppConfig, analysis: dict) -> tuple[str, str]:
    kind = analysis.get("type")
    setup = win_path(cfg.setup_file)
    if cfg.use_wrapper:
        ps = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File"
        return f"{ps} .\\Install.ps1", f"{ps} .\\Uninstall.ps1"
    if kind == "msi":
        code = cfg.detection.product_code or analysis.get("product_code", "")
        args = cfg.install_args or "/qn /norestart"
        return (f'msiexec.exe /i "{setup}" {args}',
                f"msiexec.exe /x {code} /qn /norestart" if code else "")
    if kind == "exe":
        return f'"{setup}" {cfg.install_args}'.strip(), ""
    return f'"{setup}"', ""


# --------------------------------------------------------------------------- scripts

_PS_HEADER = r"""<#
    {title}
    Aplicación : {name} {version}
    Generado por Intune Packager. Registro en:
    %ProgramData%\Microsoft\IntuneManagementExtension\Logs\{safe}_{action}.log
#>
$ErrorActionPreference = 'Stop'

# Intune ejecuta los comandos en un proceso de 32 bits: relanzamos en 64 bits si procede.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {{
    $ps64 = Join-Path $env:WINDIR 'sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path $ps64) {{
        & $ps64 -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath @args
        exit $LASTEXITCODE
    }}
}}

$AppName    = {q_name}
$AppVersion = {q_version}
$SafeName   = {q_safe}
$Here       = if ($PSScriptRoot) {{ $PSScriptRoot }} else {{ (Get-Location).Path }}
$LogDir     = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
if (-not (Test-Path $LogDir)) {{ $LogDir = $env:TEMP }}
$LogFile    = Join-Path $LogDir ('{{0}}_{action}.log' -f $SafeName)
$MarkerRoot = {marker_root}
$MarkerKey  = Join-Path $MarkerRoot ('{marker}\{{0}}' -f $SafeName)
$TimeoutMinutes  = {timeout}      # límite propio; Intune corta a los {max_runtime} min sin dejar diagnóstico
$TimeoutExitCode = 1460           # ERROR_TIMEOUT: Intune lo muestra como "tiempo de espera agotado"
$StartTime       = Get-Date

function Write-Log([string]$Message) {{
    $line = '{{0:yyyy-MM-dd HH:mm:ss}}  {{1}}' -f (Get-Date), $Message
    Write-Host $line
    try {{ Add-Content -Path $LogFile -Value $line -Encoding UTF8 }} catch {{ }}
}}

function Get-ProcessTree([int]$RootId) {{
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $seen = @{{}}
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($RootId)
    while ($queue.Count -gt 0) {{
        $id = [int]$queue.Dequeue()
        if ($seen.ContainsKey($id)) {{ continue }}
        $seen[$id] = $true
        $all | Where-Object {{ $_.ProcessId -eq $id }}
        $all | Where-Object {{ $_.ParentProcessId -eq $id -and $_.ProcessId -ne $id }} |
            ForEach-Object {{ $queue.Enqueue([int]$_.ProcessId) }}
    }}
}}

function Stop-HungInstaller([int]$RootId, [int]$Minutes) {{
    Write-Log ("TIEMPO AGOTADO: no terminó en {{0}} min. Lo más probable es que espere interacción " -f $Minutes +
               "(una ventana que nadie ve: Intune lo ejecuta como SYSTEM) o que una descarga esté bloqueada.")
    $tree = @(Get-ProcessTree $RootId)
    foreach ($t in $tree) {{
        Write-Log ("  Proceso vivo: {{0}} (PID {{1}}) {{2}}" -f $t.Name, $t.ProcessId, $t.CommandLine)
    }}
    $tempDirs = @($env:TEMP, (Join-Path $env:WINDIR 'Temp')) | Select-Object -Unique
    Get-ChildItem -Path $tempDirs -Filter *.log -ErrorAction SilentlyContinue |
        Where-Object {{ $_.LastWriteTime -gt $StartTime }} |
        Sort-Object LastWriteTime -Descending | Select-Object -First 5 |
        ForEach-Object {{
            $copy = Join-Path $LogDir ('{{0}}_timeout_{{1}}' -f $SafeName, $_.Name)
            try {{ Copy-Item -LiteralPath $_.FullName -Destination $copy -Force; Write-Log "  Log del instalador copiado: $copy" }} catch {{ }}
        }}
    [array]::Reverse($tree)
    foreach ($t in $tree) {{ Stop-Process -Id $t.ProcessId -Force -ErrorAction SilentlyContinue }}
    Write-Log 'Procesos del instalador cerrados.'
}}

function Invoke-Process([string]$FilePath, [string]$Arguments, [int]$Minutes = $TimeoutMinutes) {{
    Write-Log ("Ejecutando (límite {{2}} min): `"{{0}}`" {{1}}" -f $FilePath, $Arguments, $Minutes)
    $params = @{{ FilePath = $FilePath; PassThru = $true; WindowStyle = 'Hidden' }}
    if (-not [string]::IsNullOrWhiteSpace($Arguments)) {{ $params.ArgumentList = $Arguments }}
    $p = Start-Process @params
    $null = $p.Handle   # sin esto ExitCode queda vacío al no usar -Wait
    if (-not $p.WaitForExit($Minutes * 60000)) {{
        Stop-HungInstaller $p.Id $Minutes
        return $TimeoutExitCode
    }}
    $p.WaitForExit()
    Write-Log ("Código de salida: {{0}}" -f $p.ExitCode)
    return [int]$p.ExitCode
}}

function Invoke-PowerShell([string]$Command) {{
    # Ejecuta PowerShell en un proceso aparte para que también tenga límite de tiempo
    $full = '$ErrorActionPreference = ''Stop''; ' + $Command
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($full))
    Invoke-Process (Join-Path $PSHOME 'powershell.exe') ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {{0}}' -f $enc)
}}

function Get-InstalledEntry([string]$Pattern) {{
    $keys = @(
{uninstall_keys}
    )
    Get-ItemProperty -Path $keys -ErrorAction SilentlyContinue |
        Where-Object {{ $_.DisplayName -and $_.DisplayName -like $Pattern }}
}}
"""


def _header(cfg: AppConfig, title: str, action: str) -> str:
    name = cfg.display_name
    marker_root = "'HKCU:\\'" if cfg.install_context == "user" else "'HKLM:\\'"
    return _PS_HEADER.format(
        title=title, name=ps_comment(name), version=ps_comment(cfg.version), safe=safe_name(name), action=action,
        q_name=ps_quote(name), q_version=ps_quote(cfg.version), q_safe=ps_quote(safe_name(name)),
        marker_root=marker_root, marker=MARKER_KEY,
        timeout=int(cfg.install_timeout), max_runtime=int(cfg.max_runtime),
        uninstall_keys=",\n".join(f"        {ps_quote(k)}" for k in UNINSTALL_KEYS),
    )


_MARKER_SET = r"""
    if ($ExitCode -in 0, 1707, 3010, 1641) {
        New-Item -Path $MarkerKey -Force | Out-Null
        Set-ItemProperty -Path $MarkerKey -Name 'Version' -Value $AppVersion
        Set-ItemProperty -Path $MarkerKey -Name 'InstallDate' -Value (Get-Date -Format s)
        Write-Log "Marcador de detección escrito en $MarkerKey"
    }
"""
_MARKER_DEL = r"""
    if ($ExitCode -in 0, 1707, 3010, 1641 -and (Test-Path $MarkerKey)) {
        Remove-Item -Path $MarkerKey -Recurse -Force
        Write-Log "Marcador de detección eliminado"
    }
"""


def install_script(cfg: AppConfig, analysis: dict) -> str:
    kind = analysis.get("type")
    setup = ps_quote(win_path(cfg.setup_file))
    args = ps_quote(cfg.install_args)
    body = [f"    $Setup = Join-Path $Here {setup}",
            "    if (-not (Test-Path $Setup)) { throw \"No se encuentra el instalador: $Setup\" }"]
    if kind == "msi":
        body.append("    $MsiLog = Join-Path $LogDir ('{0}_msi_install.log' -f $SafeName)")
        body.append(f"    $ExitCode = Invoke-Process 'msiexec.exe' ('/i \"{{0}}\" {{1}} /l*v \"{{2}}\"' -f $Setup, {args}, $MsiLog)")
    elif kind == "msp":
        body.append(f"    $ExitCode = Invoke-Process 'msiexec.exe' ('/p \"{{0}}\" {{1}}' -f $Setup, {args})")
    elif kind == "exe" and (analysis.get("framework") or {}).get("id") == "wix_burn":
        # Bundle WiX Burn: su registro detallado se guarda junto al nuestro (diagnóstico de cuelgues)
        body.append("    $BurnLog = Join-Path $LogDir ('{0}_bundle.log' -f $SafeName)")
        body.append(f"    $ExitCode = Invoke-Process $Setup ('{{0}} /log \"{{1}}\"' -f {args}, $BurnLog)")
    elif kind == "exe":
        body.append(f"    $ExitCode = Invoke-Process $Setup {args}")
    elif kind == "msix":
        body += [
            "    Write-Log 'Aprovisionando paquete MSIX para todos los usuarios'",
            "    $ExitCode = Invoke-PowerShell (\"Add-AppxProvisionedPackage -Online -PackagePath '{0}' -SkipLicense | Out-Null\" -f $Setup.Replace(\"'\", \"''\"))",
        ]
    elif kind == "ps1":
        body.append(f"    $ExitCode = Invoke-Process (Join-Path $PSHOME 'powershell.exe') ('-NoProfile -ExecutionPolicy Bypass -File \"{{0}}\" {{1}}' -f $Setup, {args})")
    elif kind == "cmd":
        body.append(f"    $ExitCode = Invoke-Process 'cmd.exe' ('/c \"\"{{0}}\" {{1}}\"' -f $Setup, {args})")
    elif kind == "vbs":
        body.append(f"    $ExitCode = Invoke-Process 'cscript.exe' ('//nologo \"{{0}}\" {{1}}' -f $Setup, {args})")
    elif kind == "reg":
        body.append("    $ExitCode = Invoke-Process 'reg.exe' ('import \"{0}\"' -f $Setup)")
    else:
        body.append(f"    $ExitCode = Invoke-Process $Setup {args}")
    if kind in SCRIPT_TYPES or kind == "msp" or cfg.detection.type == "registry" and MARKER_KEY in cfg.detection.key_path:
        body.append(_MARKER_SET.rstrip("\n"))
    return (_header(cfg, "Script de INSTALACIÓN", "Install")
            + "\n$ExitCode = 0\ntry {\n    Write-Log \"=== Instalando $AppName $AppVersion ===\"\n"
            + "\n".join(body)
            + "\n}\ncatch {\n    Write-Log (\"ERROR: {0}\" -f $_.Exception.Message)\n    $ExitCode = 1603\n}\n"
            + "Write-Log \"=== Fin (código $ExitCode) ===\"\nexit $ExitCode\n")


def uninstall_script(cfg: AppConfig, analysis: dict) -> str:
    kind = analysis.get("type")
    pattern = ps_quote(cfg.detection.display_name_match or guess_display_match(cfg.display_name))
    uargs = ps_quote(cfg.uninstall_args)
    body: list[str] = []
    if kind == "msi":
        code = ps_quote(cfg.detection.product_code or analysis.get("product_code", ""))
        body.append("    $MsiLog = Join-Path $LogDir ('{0}_msi_uninstall.log' -f $SafeName)")
        body.append(f"    $ExitCode = Invoke-Process 'msiexec.exe' ('/x {{0}} /qn /norestart /l*v \"{{1}}\"' -f {code}, $MsiLog)")
    elif kind == "msix":
        ident = ps_quote(analysis.get("identity_name") or cfg.detection.display_name_match)
        body += [
            f"    $Identity = {ident}",
            "    $Id = $Identity.Replace(\"'\", \"''\")",
            "    $Cmd = \"Get-AppxProvisionedPackage -Online | Where-Object DisplayName -eq '$Id' | \" +",
            "           \"ForEach-Object { Remove-AppxProvisionedPackage -Online -PackageName `$_.PackageName | Out-Null }; \" +",
            "           \"Get-AppxPackage -AllUsers -Name '$Id' | ForEach-Object { Remove-AppxPackage -Package `$_.PackageFullName -AllUsers }\"",
            "    $ExitCode = Invoke-PowerShell $Cmd",
        ]
    elif kind in ("exe", "msp", "unknown", "zip") or kind not in SCRIPT_TYPES:
        body += [
            f"    $Entries = @(Get-InstalledEntry {pattern})",
            "    if ($Entries.Count -eq 0) { Write-Log 'La aplicación no está instalada.'; exit 0 }",
            "    foreach ($e in $Entries) {",
            "        Write-Log (\"Desinstalando: {0} {1}\" -f $e.DisplayName, $e.DisplayVersion)",
            "        $cmd = if ($e.QuietUninstallString) { $e.QuietUninstallString } else { $e.UninstallString }",
            "        if (-not $cmd) { Write-Log 'Sin UninstallString'; continue }",
            "        if ($cmd -match '(?i)msiexec' -and $cmd -match '(\\{[0-9A-F-]{36}\\})') {",
            "            $ExitCode = Invoke-Process 'msiexec.exe' ('/x {0} /qn /norestart' -f $Matches[1])",
            "        } else {",
            "            if ($cmd -match '^\\s*\"([^\"]+)\"\\s*(.*)$') { $exe = $Matches[1]; $rest = $Matches[2] }",
            "            elseif ($cmd -match '^\\s*(\\S+\\.exe)\\s*(.*)$') { $exe = $Matches[1]; $rest = $Matches[2] }",
            "            else { $exe = $cmd; $rest = '' }",
            f"            $extra = if ($e.QuietUninstallString) {{ '' }} else {{ {uargs} }}",
            "            $ExitCode = Invoke-Process $exe (\"$rest $extra\").Trim()",
            "        }",
            "    }",
        ]
    else:
        # Scripts: buscamos un script de desinstalación incluido en el paquete
        body += [
            "    $UScript = Get-ChildItem -Path $Here -File | Where-Object { $_.Name -match '(?i)^uninst' -and $_.Name -ne 'Uninstall.ps1' } | Select-Object -First 1",
            "    if ($UScript) {",
            "        switch ($UScript.Extension.ToLower()) {",
            "            '.ps1' { $ExitCode = Invoke-Process (Join-Path $PSHOME 'powershell.exe') ('-NoProfile -ExecutionPolicy Bypass -File \"{0}\"' -f $UScript.FullName) }",
            "            '.vbs' { $ExitCode = Invoke-Process 'cscript.exe' ('//nologo \"{0}\"' -f $UScript.FullName) }",
            "            '.reg' { $ExitCode = Invoke-Process 'reg.exe' ('import \"{0}\"' -f $UScript.FullName) }",
            "            default { $ExitCode = Invoke-Process 'cmd.exe' ('/c \"\"{0}\"\"' -f $UScript.FullName) }",
            "        }",
            "    } else {",
            "        Write-Log 'AVISO: no hay script de desinstalación (uninstall.*) en el paquete; solo se elimina el marcador.'",
            "        $ExitCode = 0",
            "    }",
        ]
    if kind in SCRIPT_TYPES or kind == "msp" or cfg.detection.type == "registry" and MARKER_KEY in cfg.detection.key_path:
        body.append(_MARKER_DEL.rstrip("\n"))
    return (_header(cfg, "Script de DESINSTALACIÓN", "Uninstall")
            + "\n$ExitCode = 0\ntry {\n    Write-Log \"=== Desinstalando $AppName ===\"\n"
            + "\n".join(body)
            + "\n}\ncatch {\n    Write-Log (\"ERROR: {0}\" -f $_.Exception.Message)\n    $ExitCode = 1603\n}\n"
            + "Write-Log \"=== Fin (código $ExitCode) ===\"\nexit $ExitCode\n")


def detection_script(cfg: AppConfig, analysis: dict) -> str:
    if cfg.detection.script.strip():
        return cfg.detection.script.strip() + "\n"
    d = cfg.detection
    version = ps_quote(d.product_version or "")
    if analysis.get("type") == "msix":
        ident = ps_quote(analysis.get("identity_name") or d.display_name_match)
        return f"""# Detección Intune (MSIX): salida por STDOUT + exit 0 = instalado
$Identity = {ident}
$MinVersion = {version}
$pkg = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object DisplayName -eq $Identity)
if (-not $pkg) {{ $pkg = @(Get-AppxPackage -AllUsers -Name $Identity -ErrorAction SilentlyContinue) }}
foreach ($p in $pkg) {{
    if (-not $MinVersion -or [version]$p.Version -ge [version]$MinVersion) {{
        Write-Output "Detectado $Identity $($p.Version)"
        exit 0
    }}
}}
exit 1
"""
    op = {"greaterThanOrEqual": "-ge", "equal": "-eq", "greaterThan": "-gt",
          "notEqual": "-ne", "lessThan": "-lt", "lessThanOrEqual": "-le"}.get(d.version_operator, "")
    pattern = ps_quote(d.display_name_match or guess_display_match(cfg.display_name))
    keys = ",\n".join(f"    {ps_quote(k)}" for k in UNINSTALL_KEYS)
    return f"""# Detección Intune: salida por STDOUT + exit 0 = instalado; cualquier otro caso = no instalado
$Pattern    = {pattern}
$Version    = {version}
$Operator   = '{op}'
$Keys = @(
{keys}
)
$apps = Get-ItemProperty -Path $Keys -ErrorAction SilentlyContinue |
    Where-Object {{ $_.DisplayName -and $_.DisplayName -like $Pattern }}
foreach ($a in $apps) {{
    $ok = $true
    if ($Operator -and $Version) {{
        try {{
            $v = (($a.DisplayVersion -replace '[^0-9.]', '').Trim('.'))
            if ($v -notmatch '\\.') {{ $v = "$v.0" }}
            $cmp = ([version]$v).CompareTo([version]$Version)
            $ok = switch ($Operator) {{
                '-eq' {{ $cmp -eq 0 }}  '-ne' {{ $cmp -ne 0 }}
                '-gt' {{ $cmp -gt 0 }}  '-ge' {{ $cmp -ge 0 }}
                '-lt' {{ $cmp -lt 0 }}  '-le' {{ $cmp -le 0 }}
                default {{ $true }}
            }}
        }} catch {{ $ok = ($a.DisplayVersion -eq $Version) }}
    }}
    if ($ok) {{
        Write-Output ("Detectado: {{0}} {{1}}" -f $a.DisplayName, $a.DisplayVersion)
        exit 0
    }}
}}
exit 1
"""


# --------------------------------------------------------------------------- Graph / módulo

def graph_rules(cfg: AppConfig, analysis: dict) -> list[dict]:
    d = cfg.detection
    if d.type == "msi":
        rule = {"@odata.type": "#microsoft.graph.win32LobAppProductCodeRule", "ruleType": "detection",
                "productCode": d.product_code, "productVersionOperator": d.version_operator,
                "productVersion": d.product_version if d.version_operator != "notConfigured" else None}
    elif d.type == "file":
        op = d.file_detection
        rule = {"@odata.type": "#microsoft.graph.win32LobAppFileSystemRule", "ruleType": "detection",
                "path": d.path, "fileOrFolderName": d.file_or_folder, "check32BitOn64System": d.check_32bit,
                "operationType": op,
                "operator": "greaterThanOrEqual" if op != "exists" else "notConfigured",
                "comparisonValue": d.file_version or None}
    elif d.type == "registry":
        op = d.registry_detection
        rule = {"@odata.type": "#microsoft.graph.win32LobAppRegistryRule", "ruleType": "detection",
                "keyPath": d.key_path, "valueName": d.value_name or None,
                "check32BitOn64System": d.check_32bit, "operationType": op,
                "operator": "equal" if op in ("string", "integer") else
                            ("greaterThanOrEqual" if op == "version" else "notConfigured"),
                "comparisonValue": d.registry_value or None}
    else:
        script = detection_script(cfg, analysis)
        rule = {"@odata.type": "#microsoft.graph.win32LobAppPowerShellScriptRule", "ruleType": "detection",
                "displayName": None, "enforceSignatureCheck": False, "runAs32Bit": False,
                "runAsAccount": None, "operationType": "notConfigured", "operator": "notConfigured",
                "comparisonValue": None,
                "scriptContent": base64.b64encode(script.encode("utf-8")).decode()}
    return [rule]


def graph_body(cfg: AppConfig, analysis: dict, intunewin_name: str) -> dict:
    arch = {"x64": "x64", "x86": "x86", "arm64": "arm64", "x64x86": "x86,x64", "all": "x86,x64,arm64"}
    msi = None
    if analysis.get("type") == "msi":
        msi = {"productCode": analysis.get("product_code"), "productVersion": analysis.get("product_version"),
               "upgradeCode": analysis.get("upgrade_code"), "requiresReboot": bool(analysis.get("requires_reboot")),
               "packageType": "perMachine" if analysis.get("execution_context") != "User" else "perUser",
               "productName": analysis.get("product_name"), "publisher": analysis.get("manufacturer")}
    return {
        "@odata.type": "#microsoft.graph.win32LobApp",
        "displayName": cfg.display_name,
        "description": cfg.description or cfg.display_name,
        "publisher": cfg.publisher,
        "displayVersion": cfg.version,
        "developer": cfg.developer, "owner": cfg.owner, "notes": cfg.notes,
        "informationUrl": cfg.information_url or None, "privacyInformationUrl": cfg.privacy_url or None,
        "isFeatured": False,
        "fileName": intunewin_name,
        "setupFilePath": win_path(cfg.setup_file),
        "installCommandLine": cfg.install_command,
        "uninstallCommandLine": cfg.uninstall_command,
        "allowAvailableUninstall": cfg.allow_available_uninstall,
        "applicableArchitectures": arch[cfg.architecture].replace("arm64", "").strip(",") or "x64",
        "allowedArchitectures": arch[cfg.architecture],
        "minimumSupportedWindowsRelease": OS_RELEASES.get(cfg.min_os, "21H2"),
        "minimumFreeDiskSpaceInMB": cfg.min_disk_mb,
        "minimumMemoryInMB": cfg.min_memory_mb,
        "installExperience": {"@odata.type": "microsoft.graph.win32LobAppInstallExperience",
                              "runAsAccount": cfg.install_context,
                              "deviceRestartBehavior": cfg.restart_behavior,
                              "maxRunTimeInMinutes": cfg.max_runtime},
        "returnCodes": [{"@odata.type": "microsoft.graph.win32LobAppReturnCode",
                         "returnCode": r.code, "type": r.type} for r in cfg.return_codes],
        "rules": graph_rules(cfg, analysis),
        "msiInformation": msi,
    }


def upload_script(cfg: AppConfig, analysis: dict, intunewin_name: str, has_icon: bool) -> str:
    d = cfg.detection
    if d.type == "msi":
        det = f"$Detection = New-IntuneWin32AppDetectionRuleMSI -ProductCode {ps_quote(d.product_code)}"
        if d.version_operator != "notConfigured" and d.product_version:
            det += f" -ProductVersionOperator {ps_quote(d.version_operator)} -ProductVersion {ps_quote(d.product_version)}"
    elif d.type == "file":
        if d.file_detection == "version":
            det = (f"$Detection = New-IntuneWin32AppDetectionRuleFile -Version -Path {ps_quote(d.path)} "
                   f"-FileOrFolder {ps_quote(d.file_or_folder)} -Operator 'greaterThanOrEqual' "
                   f"-VersionValue {ps_quote(d.file_version)} -Check32BitOn64System ${str(d.check_32bit).lower()}")
        else:
            det = (f"$Detection = New-IntuneWin32AppDetectionRuleFile -Existence -Path {ps_quote(d.path)} "
                   f"-FileOrFolder {ps_quote(d.file_or_folder)} -DetectionType 'exists' "
                   f"-Check32BitOn64System ${str(d.check_32bit).lower()}")
    elif d.type == "registry":
        if d.registry_detection == "version":
            det = (f"$Detection = New-IntuneWin32AppDetectionRuleRegistry -VersionComparison "
                   f"-KeyPath {ps_quote(d.key_path)} -ValueName {ps_quote(d.value_name)} "
                   f"-VersionComparisonOperator 'greaterThanOrEqual' -VersionComparisonValue {ps_quote(d.registry_value)}")
        elif d.registry_detection == "string":
            det = (f"$Detection = New-IntuneWin32AppDetectionRuleRegistry -StringComparison "
                   f"-KeyPath {ps_quote(d.key_path)} -ValueName {ps_quote(d.value_name)} "
                   f"-StringComparisonOperator 'equal' -StringComparisonValue {ps_quote(d.registry_value)}")
        else:
            vn = f" -ValueName {ps_quote(d.value_name)}" if d.value_name else ""
            det = (f"$Detection = New-IntuneWin32AppDetectionRuleRegistry -Existence "
                   f"-KeyPath {ps_quote(d.key_path)}{vn} -DetectionType 'exists' "
                   f"-Check32BitOn64System ${str(d.check_32bit).lower()}")
    else:
        det = ("$Detection = New-IntuneWin32AppDetectionRuleScript -ScriptFile (Join-Path $Here 'Detect.ps1') "
               "-EnforceSignatureCheck $false -RunAs32Bit $false")
    arch = {"x64": "x64", "x86": "x86", "arm64": "arm64", "x64x86": "x64x86", "all": "AllWithARM64"}[cfg.architecture]
    req = f"$Requirement = New-IntuneWin32AppRequirementRule -Architecture {ps_quote(arch)} -MinimumSupportedWindowsRelease {ps_quote(cfg.min_os)}"
    if cfg.min_disk_mb:
        req += f" -MinimumFreeDiskSpaceInMB {cfg.min_disk_mb}"
    if cfg.min_memory_mb:
        req += f" -MinimumMemoryInMB {cfg.min_memory_mb}"
    rc_lines = "\n".join(
        f"    New-IntuneWin32AppReturnCode -ReturnCode {r.code} -Type {ps_quote(r.type)}"
        for r in cfg.return_codes if r.code not in (0, 1707, 3010, 1641, 1618))
    icon = "    Icon = New-IntuneWin32AppIcon -FilePath (Join-Path $Here 'icon.png')\n" if has_icon else ""
    optional = ""
    for k, v in (("Developer", cfg.developer), ("Owner", cfg.owner), ("Notes", cfg.notes),
                 ("InformationURL", cfg.information_url), ("PrivacyURL", cfg.privacy_url)):
        if v:
            optional += f"    {k} = {ps_quote(v)}\n"
    return f"""<#
    Sube "{ps_comment(cfg.display_name)}" a Microsoft Intune como aplicación Win32.
    Requisitos: PowerShell 5.1+/7, módulo IntuneWin32App y permisos de administrador de Intune
    (DeviceManagementApps.ReadWrite.All).
    Uso:  .\\Upload-ToIntune.ps1 -TenantId contoso.onmicrosoft.com
#>
param(
    [Parameter(Mandatory = ${'false' if cfg.tenant_id else 'true'})]
    [string]$TenantId = {ps_quote(cfg.tenant_id)},
    [string]$ClientId
)
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot

if (-not (Get-Module -ListAvailable -Name IntuneWin32App)) {{
    Write-Host 'Instalando el módulo IntuneWin32App...' -ForegroundColor Cyan
    Install-Module -Name IntuneWin32App -Scope CurrentUser -Force -AllowClobber
}}
Import-Module IntuneWin32App

if ($ClientId) {{ Connect-MSIntuneGraph -TenantID $TenantId -ClientID $ClientId -Interactive }}
else {{ Connect-MSIntuneGraph -TenantID $TenantId -Interactive }}

{det}
{req}
$ReturnCodes = @(
{rc_lines}
) | Where-Object {{ $_ }}

$params = @{{
    FilePath             = Join-Path $Here {ps_quote(intunewin_name)}
    DisplayName          = {ps_quote(cfg.display_name)}
    Description          = {ps_quote(cfg.description or cfg.display_name)}
    Publisher            = {ps_quote(cfg.publisher or 'Desconocido')}
    AppVersion           = {ps_quote(cfg.version)}
    InstallExperience    = {ps_quote(cfg.install_context)}
    RestartBehavior      = {ps_quote(cfg.restart_behavior)}
    DetectionRule        = $Detection
    RequirementRule      = $Requirement
    InstallCommandLine   = {ps_quote(cfg.install_command)}
    UninstallCommandLine = {ps_quote(cfg.uninstall_command)}
    AllowAvailableUninstall = ${str(cfg.allow_available_uninstall).lower()}
{optional}{icon}}}
if ($ReturnCodes) {{ $params.ReturnCode = $ReturnCodes }}

$app = Add-IntuneWin32App @params -Verbose
Write-Host ("Aplicación creada: {{0}} ({{1}})" -f $app.displayName, $app.id) -ForegroundColor Green
"""


TEST_TEMPLATE = Path(__file__).resolve().parent / "test_package_template.ps1"


def test_package_script(cfg: AppConfig, intunewin_name: str) -> str:
    """Test-Package.ps1: prueba real de instalación/detección/desinstalación como SYSTEM y con límite."""
    ok_types = {"success", "softReboot", "hardReboot"}
    codes = sorted({r.code for r in cfg.return_codes if r.type in ok_types} | {0})
    # Con wrapper, la prueba espera un poco más que el wrapper para comprobar que es él quien corta
    timeout = cfg.install_timeout + 5 if cfg.use_wrapper else cfg.install_timeout
    script = TEST_TEMPLATE.read_text(encoding="utf-8")
    values = {
        "__INTUNEWIN__": ps_quote(intunewin_name),
        "__TIMEOUT__": str(int(timeout)),
        "__APP__": ps_quote(cfg.display_name),
        "__APP_COMMENT__": ps_comment(cfg.display_name),
        "__INSTALL__": ps_quote(cfg.install_command),
        "__UNINSTALL__": ps_quote(cfg.uninstall_command),
        "__SUCCESS_CODES__": ", ".join(str(c) for c in codes),
        "__DETECTION__": _detection_ps_block(cfg),
    }
    for k, v in values.items():
        script = script.replace(k, v)
    if cfg.install_context == "user":
        script = script.replace("[string]$RunAs = 'System'", "[string]$RunAs = 'CurrentUser'")
    return script


def sandbox_files(cfg: AppConfig, intunewin_name: str) -> tuple[str, str]:
    """Devuelve (Test-InSandbox.wsb, Test-Package.ps1)."""
    test_ps1 = test_package_script(cfg, intunewin_name)
    wsb = """<Configuration>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>%PACKAGE_FOLDER%</HostFolder>
      <SandboxFolder>C:\\Package</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -NoExit -File C:\\Package\\Test-Package.ps1</Command>
  </LogonCommand>
  <MemoryInMB>4096</MemoryInMB>
</Configuration>
"""
    return wsb, test_ps1


SANDBOX_LAUNCHER = r"""@echo off
rem Ajusta la carpeta mapeada al lugar donde esta este paquete y abre Windows Sandbox
setlocal
set "HERE=%~dp0"
set "HERE=%HERE:~0,-1%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
  "$f = Join-Path $env:HERE 'Test-InSandbox.wsb'; (Get-Content $f -Raw) -replace '<HostFolder>.*?</HostFolder>', ('<HostFolder>' + $env:HERE + '</HostFolder>') | Set-Content $f -Encoding UTF8"
if not exist "%windir%\System32\WindowsSandbox.exe" (
  echo Windows Sandbox no esta habilitado. Activalo con:
  echo   Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All
  pause
  exit /b 1
)
start "" "%HERE%\Test-InSandbox.wsb"
"""


def _detection_ps_block(cfg: AppConfig) -> str:
    d = cfg.detection
    if d.type == "msi":
        code = ps_quote(d.product_code)
        return (f"    $c = {code}\n"
                "    return [bool](Get-ItemProperty -Path @(\n"
                "        \"HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\$c\",\n"
                "        \"HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\$c\") -ErrorAction SilentlyContinue)")
    if d.type == "file":
        p = ps_quote(d.path.rstrip("\\") + "\\" + d.file_or_folder)
        return f"    return Test-Path ([Environment]::ExpandEnvironmentVariables({p}))"
    if d.type == "registry":
        kp = d.key_path.replace("HKEY_LOCAL_MACHINE", "HKLM:").replace("HKEY_CURRENT_USER", "HKCU:")
        if d.value_name:
            return (f"    $v = Get-ItemProperty -Path {ps_quote(kp)} -Name {ps_quote(d.value_name)} -ErrorAction SilentlyContinue\n"
                    "    return [bool]$v")
        return f"    return Test-Path {ps_quote(kp)}"
    # Igual que Intune: el script de detección se ejecuta como SYSTEM, en 64 bits y con límite de tiempo
    return ("    $r = Invoke-PackageCommand ('powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"' + $DetectScript + '\"') 'deteccion' 5\n"
            "    return (-not $r.TimedOut -and $r.ExitCode -eq 0 -and \"$($r.Output)\".Trim().Length -gt 0)")


def readme(cfg: AppConfig, analysis: dict, intunewin_name: str, checks: list[dict]) -> str:
    d = cfg.detection
    det_desc = {
        "msi": f"MSI · Código de producto `{d.product_code}`"
               + (f" · Versión {d.version_operator} `{d.product_version}`" if d.version_operator != "notConfigured" else ""),
        "file": f"Fichero · `{d.path}\\{d.file_or_folder}` ({d.file_detection})",
        "registry": f"Registro · `{d.key_path}` valor `{d.value_name or '(clave)'}` ({d.registry_detection})",
        "script": "Script personalizado · subir `Detect.ps1` (ejecutar como 64 bits, sin comprobar firma)",
    }[d.type]
    fails = [c for c in checks if c["status"] == "fail"]
    warns = [c for c in checks if c["status"] == "warn"]
    lines = [
        f"# {cfg.display_name} {cfg.version}",
        "",
        "Paquete preparado por **Intune Packager**.",
        "",
        "## Contenido",
        f"- `{intunewin_name}` – paquete cifrado para Intune",
        "- `Upload-ToIntune.ps1` – crea la aplicación en Intune automáticamente (módulo IntuneWin32App)",
        "- `win32LobApp.json` – cuerpo para Microsoft Graph (`POST /deviceAppManagement/mobileApps`)",
        "- `Detect.ps1` – script de detección" if d.type == "script" else "- (detección nativa: sin script)",
        "- `Test-InSandbox.wsb` + `Test-Package.ps1` – prueba de instalación/detección/desinstalación",
        "- `Start-SandboxTest.cmd` – lanza la prueba en Windows Sandbox con un doble clic",
        "- `report.json` – análisis y resultado de todas las pruebas",
        "",
        "## Valores para el portal de Intune (Apps › Windows › Agregar › Aplicación Win32)",
        "",
        "| Campo | Valor |", "|---|---|",
        f"| Nombre | {cfg.display_name} |",
        f"| Editor | {cfg.publisher} |",
        f"| Versión | {cfg.version} |",
        f"| Comando de instalación | `{cfg.install_command}` |",
        f"| Comando de desinstalación | `{cfg.uninstall_command}` |",
        f"| Comportamiento de instalación | {'Sistema' if cfg.install_context == 'system' else 'Usuario'} |",
        f"| Reinicio del dispositivo | {cfg.restart_behavior} |",
        f"| Arquitectura | {cfg.architecture} |",
        f"| SO mínimo | {cfg.min_os} |",
        f"| Detección | {det_desc} |",
        f"| Códigos de retorno | {', '.join(f'{r.code}={r.type}' for r in cfg.return_codes)} |",
        "",
        "## Subida automática",
        "```powershell",
        "Set-ExecutionPolicy -Scope Process Bypass",
        ".\\Upload-ToIntune.ps1 -TenantId contoso.onmicrosoft.com",
        "```",
        "",
        "## Prueba en Windows Sandbox",
        "Ejecuta `Start-SandboxTest.cmd` (requiere la característica *Windows Sandbox*). "
        "El resultado queda en `sandbox-result.json`.",
        "",
        "## Resultado de las pruebas",
        f"- Correctas: {sum(c['status'] == 'pass' for c in checks)}",
        f"- Avisos: {len(warns)}",
        f"- Errores: {len(fails)}",
    ]
    for c in fails + warns:
        lines.append(f"  - **{c['status'].upper()}** {c['name']}: {c['detail']}")
    return "\n".join(lines) + "\n"


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False)
