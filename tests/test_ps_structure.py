"""Validación estructural de TODOS los scripts PowerShell generados, en todas las
combinaciones de tipo de instalador, wrapper, detección, contexto y nombres raros.
No necesita PowerShell (ver tests/test_powershell.py para el análisis con pwsh real)."""
import itertools
import shutil
import zipfile

import pytest

from app import generator as g
from app.analyzers import analyze_file
from app.models import DetectionRule
from tests.conftest import MSIX_MANIFEST
from tests.ps_lexer import executable_text, lex_errors, try_has_handler

NAMES = ["Fabrikam Tool", "O'Neil's App", 'Quote "App" $(rm -rf)', "Ñandú & Café 100%", "a`b{c}[d](e)#f"]
DETECTIONS = [
    DetectionRule(type="msi", product_code="{11111111-2222-3333-4444-555555555555}",
                  product_version="1.0", version_operator="greaterThanOrEqual"),
    DetectionRule(type="file", path="%ProgramFiles%\\It's", file_or_folder="a.exe"),
    DetectionRule(type="file", path="C:\\App", file_or_folder="a.exe", file_detection="version", file_version="1.2"),
    DetectionRule(type="registry", key_path="HKEY_LOCAL_MACHINE\\SOFTWARE\\X'Y", value_name="V"),
    DetectionRule(type="registry", key_path="HKEY_CURRENT_USER\\SOFTWARE\\X", value_name="V",
                  registry_detection="version", registry_value="2.0"),
    DetectionRule(type="registry", key_path="HKEY_LOCAL_MACHINE\\SOFTWARE\\X", value_name="V",
                  registry_detection="string", registry_value="ok"),
    DetectionRule(type="registry", key_path="HKEY_LOCAL_MACHINE\\SOFTWARE\\X"),
    DetectionRule(type="script", display_name_match="It's*", product_version="1.0",
                  version_operator="greaterThanOrEqual"),
    DetectionRule(type="script", display_name_match="X*"),
]


@pytest.fixture(scope="module")
def installers(tmp_path_factory, fixtures_dir=None):
    from pathlib import Path
    fx = Path(__file__).parent / "fixtures"
    d = tmp_path_factory.mktemp("inst")
    out = {}
    for f in ("sample.msi", "nsis_setup.exe", "plain.exe"):
        shutil.copy(fx / f, d / f)
        out[f] = d / f
    m = d / "app.msix"
    with zipfile.ZipFile(m, "w") as z:
        z.writestr("AppxManifest.xml", MSIX_MANIFEST)
    out["app.msix"] = m
    for name, body in (("Set-Thing.ps1", "Write-Output 1"), ("run.cmd", "echo"), ("x.vbs", "x"),
                       ("y.reg", "REGEDIT4"), ("patch.msp", "")):
        (d / name).write_text(body)
        out[name] = d / name
    (d / "patch.msp").write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 512)
    return out


def all_scripts(cfg, a):
    name = "pkg.intunewin"
    yield "Install.ps1", g.install_script(cfg, a)
    yield "Uninstall.ps1", g.uninstall_script(cfg, a)
    yield "Detect.ps1", g.detection_script(cfg, a)
    yield "Upload-ToIntune.ps1", g.upload_script(cfg, a, name, True)
    yield "Test-Package.ps1", g.sandbox_files(cfg, name)[1]


def check(cfg, a, label):
    for fname, text in all_scripts(cfg, a):
        errs = lex_errors(text)
        assert not errs, f"{label} · {fname}: {errs}\n{text}"
        assert try_has_handler(text), f"{label} · {fname}: try sin catch"
        # Llaves dobles = restos de plantillas Python mal escapadas (crean bloques que no se ejecutan)
        code = executable_text(text)
        assert "{{" not in code and "}}" not in code, f"{label} · {fname}: llaves dobles en el código"


INSTALLERS = ["sample.msi", "nsis_setup.exe", "plain.exe", "app.msix", "Set-Thing.ps1",
              "run.cmd", "x.vbs", "y.reg", "patch.msp"]


@pytest.mark.parametrize("inst", INSTALLERS)
def test_suggested_config_scripts(installers, inst):
    a = analyze_file(installers[inst])
    cfg = g.suggest_config(a, inst)
    check(cfg, a, inst)


@pytest.mark.parametrize("inst,det", list(itertools.product(INSTALLERS, range(len(DETECTIONS)))))
def test_every_detection_rule(installers, inst, det):
    a = analyze_file(installers[inst])
    cfg = g.suggest_config(a, inst)
    cfg.detection = DETECTIONS[det]
    for wrapper, ctx in itertools.product((True, False), ("system", "user")):
        cfg.use_wrapper, cfg.install_context = wrapper, ctx
        cfg.install_command, cfg.uninstall_command = g.default_commands(cfg, a)
        check(cfg, a, f"{inst}/{DETECTIONS[det].type}/{wrapper}/{ctx}")


@pytest.mark.parametrize("name", NAMES)
def test_hostile_names(installers, name):
    for inst in ("sample.msi", "nsis_setup.exe", "Set-Thing.ps1", "app.msix"):
        a = analyze_file(installers[inst])
        a["product_name"] = name
        a["manufacturer"] = name
        cfg = g.suggest_config(a, inst)
        cfg.description = cfg.notes = cfg.owner = cfg.developer = name
        cfg.install_args = "/D='C:\\Program Files\\It''s' \"/LOG=x y\""
        cfg.uninstall_args = name
        cfg.tenant_id = name
        cfg.version = name
        check(cfg, a, f"{inst}/{name}")


def test_lexer_catches_errors():
    assert lex_errors("if ($a) { 'x'")
    assert lex_errors("$x = 'abc")
    assert lex_errors('Write-Output "abc')
    assert lex_errors("<# sin cerrar")
    assert lex_errors("foo(]")
    assert not lex_errors("Write-Host \"a $($b.c) `\" d\" # } comentario\n'it''s' <# } #>")


CANARY = "Invoke-Canary"
EVIL = [
    f"X #> {CANARY} <#",
    f"X $({CANARY})",
    f'X"; {CANARY}; "',
    f"X'; {CANARY}; '",
    f"X`n{CANARY}",
    f"X\n{CANARY}",
    f"X\r\n{CANARY} #",
]


@pytest.mark.parametrize("evil", EVIL)
@pytest.mark.parametrize("inst", ["nsis_setup.exe", "sample.msi", "Set-Thing.ps1", "app.msix"])
def test_hostile_text_cannot_inject_code(installers, inst, evil):
    """Ningún texto introducido por el usuario o leído del instalador debe acabar como código."""
    a = analyze_file(installers[inst])
    a["product_name"] = a["manufacturer"] = a["identity_name"] = evil
    cfg = g.suggest_config(a, inst)
    for f in ("display_name", "description", "publisher", "version", "notes", "owner", "developer",
              "information_url", "privacy_url", "tenant_id"):
        setattr(cfg, f, evil)
    cfg.detection.display_name_match = evil
    cfg.install_command = cfg.uninstall_command = evil
    for fname, text in all_scripts(cfg, a):
        code = executable_text(text)
        assert CANARY not in code, f"{fname}: inyección con {evil!r}"
