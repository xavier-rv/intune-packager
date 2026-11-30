import base64
import json
import re

from app import generator as g
from app.analyzers import analyze_file
from app.models import AppConfig, DetectionRule


def cfg_for(path, rel=None):
    a = analyze_file(path)
    return a, g.suggest_config(a, rel or path.name)


def test_msi_suggestion(fixtures):
    a, c = cfg_for(fixtures / "sample.msi")
    assert c.use_wrapper is True          # siempre con wrapper: límite de tiempo y diagnóstico
    assert c.install_args == "/qn /norestart"
    assert c.install_command.endswith("-File .\\Install.ps1")
    assert c.install_timeout < c.max_runtime
    c.use_wrapper = False                   # sin wrapper sigue generando msiexec directo
    inst, uninst = g.default_commands(c, a)
    assert inst == 'msiexec.exe /i "sample.msi" /qn /norestart'
    assert uninst == "msiexec.exe /x {11111111-2222-3333-4444-555555555555} /qn /norestart"
    assert c.detection.type == "msi"
    assert c.detection.product_code == a["product_code"]
    assert c.detection.version_operator == "greaterThanOrEqual"
    assert c.architecture == "x64"
    assert c.install_context == "system"


def test_exe_suggestion(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    assert c.use_wrapper
    assert c.install_args == "/S"
    assert "Install.ps1" in c.install_command and "Uninstall.ps1" in c.uninstall_command
    assert c.detection.type == "script"
    assert c.detection.display_name_match == "Fabrikam Tool*"
    assert c.publisher == "Fabrikam Inc"


def test_exe_without_wrapper(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    c.use_wrapper = False
    inst, _ = g.default_commands(c, a)
    assert inst == '"nsis_setup.exe" /S'


def test_script_suggestion_uses_marker(tmp_path):
    p = tmp_path / "Set-Wallpaper.ps1"
    p.write_text("Write-Output 1")
    a, c = cfg_for(p)
    assert c.detection.type == "registry"
    assert c.detection.key_path == "HKEY_LOCAL_MACHINE\\SOFTWARE\\IntunePackager\\Apps\\Set-Wallpaper"
    script = g.install_script(c, a)
    assert "Set-ItemProperty -Path $MarkerKey -Name 'Version'" in script
    assert "Remove-Item -Path $MarkerKey" in g.uninstall_script(c, a)


def test_guess_display_match():
    assert g.guess_display_match("Notepad++ v8.6.2 x64") == "Notepad++*"
    assert g.guess_display_match("7-Zip 23.01 (x64)") == "7-Zip*"
    assert g.guess_display_match("Google Chrome") == "Google Chrome*"


def test_ps_quote_escapes():
    assert g.ps_quote("O'Brien") == "'O''Brien'"
    assert g.ps_quote("") == "''"


def test_safe_name():
    assert g.safe_name("My App: 2.0 / x64") == "My_App_2.0_x64"
    assert g.safe_name("***") == "App"


def test_install_script_structure(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    s = g.install_script(c, a)
    assert "sysnative" in s                                    # relanzado a 64 bits
    assert "$ExitCode = Invoke-Process $Setup '/S'" in s
    assert "exit $ExitCode" in s
    # Write-Log no debe escribir en el pipeline: contaminaría el valor de retorno de Invoke-Process
    write_log = s[s.index("function Write-Log"):s.index("function Invoke-Process")]
    assert "Write-Output" not in write_log
    assert s.count("{") == s.count("}")


def test_msi_wrapper_script(fixtures):
    a, c = cfg_for(fixtures / "sample.msi")
    c.use_wrapper = True
    s = g.install_script(c, a)
    assert "msiexec.exe" in s and "/l*v" in s
    u = g.uninstall_script(c, a)
    assert "{11111111-2222-3333-4444-555555555555}" in u


def test_uninstall_from_registry(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    u = g.uninstall_script(c, a)
    assert "Get-InstalledEntry 'Fabrikam Tool*'" in u
    assert "QuietUninstallString" in u
    assert "WOW6432Node" in u


def test_detection_script(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    d = g.detection_script(c, a)
    assert "$Pattern    = 'Fabrikam Tool*'" in d
    assert "$Operator   = '-ge'" in d
    assert "Invoke-Expression" not in d
    assert "exit 0" in d and "exit 1" in d
    c.detection.script = "Write-Output 'x'; exit 0"
    assert g.detection_script(c, a).strip() == "Write-Output 'x'; exit 0"


def test_msix_scripts(msix_file):
    a, c = cfg_for(msix_file)
    assert "Add-AppxProvisionedPackage" in g.install_script(c, a)
    assert "Remove-AppxProvisionedPackage" in g.uninstall_script(c, a)
    assert "Contoso.Notes" in g.detection_script(c, a)


def test_graph_body_msi(fixtures):
    a, c = cfg_for(fixtures / "sample.msi")
    body = g.graph_body(c, a, "sample.intunewin")
    json.dumps(body)
    assert body["@odata.type"] == "#microsoft.graph.win32LobApp"
    assert body["setupFilePath"] == "sample.msi"
    assert body["installExperience"]["runAsAccount"] == "system"
    rule = body["rules"][0]
    assert rule["@odata.type"] == "#microsoft.graph.win32LobAppProductCodeRule"
    assert rule["productVersion"] == "2.5.1"
    assert body["msiInformation"]["productCode"] == a["product_code"]
    assert {r["returnCode"] for r in body["returnCodes"]} >= {0, 3010, 1641, 1618}


def test_graph_body_script_rule(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    rule = g.graph_body(c, a, "x.intunewin")["rules"][0]
    assert rule["@odata.type"] == "#microsoft.graph.win32LobAppPowerShellScriptRule"
    assert "Fabrikam Tool*" in base64.b64decode(rule["scriptContent"]).decode()


def test_graph_file_and_registry_rules(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    c.detection = DetectionRule(type="file", path="%ProgramFiles%\\Fab", file_or_folder="fab.exe",
                                file_detection="version", file_version="3.1")
    r = g.graph_rules(c, a)[0]
    assert r["operationType"] == "version" and r["operator"] == "greaterThanOrEqual"
    c.detection = DetectionRule(type="registry", key_path="HKEY_LOCAL_MACHINE\\SOFTWARE\\Fab",
                                value_name="Ver", registry_detection="string", registry_value="1")
    r = g.graph_rules(c, a)[0]
    assert r["operationType"] == "string" and r["operator"] == "equal"


def test_upload_script(fixtures):
    a, c = cfg_for(fixtures / "sample.msi")
    c.tenant_id = "contoso.onmicrosoft.com"
    s = g.upload_script(c, a, "sample.intunewin", has_icon=True)
    assert "Add-IntuneWin32App @params" in s
    assert "New-IntuneWin32AppDetectionRuleMSI -ProductCode '{11111111-2222-3333-4444-555555555555}'" in s
    assert "-ProductVersionOperator 'greaterThanOrEqual'" in s
    assert "New-IntuneWin32AppIcon" in s
    assert "Mandatory = $false" in s
    assert "'contoso.onmicrosoft.com'" in s


def test_upload_script_custom_return_codes(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    c.return_codes.append(c.return_codes[0].model_copy(update={"code": 42, "type": "failed"}))
    s = g.upload_script(c, a, "x.intunewin", False)
    assert "New-IntuneWin32AppReturnCode -ReturnCode 42 -Type 'failed'" in s


def test_sandbox_files(fixtures):
    a, c = cfg_for(fixtures / "nsis_setup.exe")
    wsb, ps = g.sandbox_files(c, "nsis_setup.intunewin")
    assert "<MappedFolder>" in wsb and "Test-Package.ps1" in wsb
    assert "HMACSHA256" in ps and "CryptoStream" in ps            # descifrado en streaming
    assert "NT AUTHORITY\\SYSTEM" in ps                            # instala como SYSTEM, igual que Intune
    assert f"[int]$TimeoutMinutes = {c.install_timeout + 5}" in ps  # algo más que el wrapper
    assert "__" not in ps.replace("$__", "")                       # sin marcadores sin sustituir
    assert "Detect.ps1" in ps


def test_readme(fixtures):
    a, c = cfg_for(fixtures / "sample.msi")
    md = g.readme(c, a, "sample.intunewin", [{"status": "warn", "name": "X", "detail": "y"}])
    assert "| Comando de instalación |" in md
    assert "**WARN** X: y" in md


def test_quotes_in_names_are_safe(fixtures):
    a = analyze_file(fixtures / "nsis_setup.exe")
    c = AppConfig(setup_file="nsis_setup.exe", display_name="O'Neil's App", publisher="A'B",
                  install_args="/S /D='C:\\x'")
    c.install_command, c.uninstall_command = g.default_commands(c, a)
    for s in (g.install_script(c, a), g.uninstall_script(c, a), g.upload_script(c, a, "x.intunewin", False)):
        # cada comilla simple dentro de un literal debe ir duplicada
        for lit in re.findall(r"'(?:[^']|'')*'", s):
            assert "'" not in lit[1:-1].replace("''", "")
