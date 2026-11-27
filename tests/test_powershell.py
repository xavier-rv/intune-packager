"""Valida con PowerShell real los scripts generados (se omite si no hay pwsh/powershell)."""
import shutil

import pytest

from app import checks as chk
from app import generator as g
from app.analyzers import analyze_file

pytestmark = pytest.mark.skipif(chk._pwsh() is None, reason="PowerShell no disponible")


@pytest.mark.parametrize("fixture", ["sample.msi", "nsis_setup.exe", "plain.exe"])
def test_generated_scripts_parse(tmp_path, fixtures, fixture):
    shutil.copy(fixtures / fixture, tmp_path / fixture)
    a = analyze_file(tmp_path / fixture)
    c = g.suggest_config(a, fixture)
    c.use_wrapper = True
    assert chk.powershell_syntax(c, a) == []


def test_parser_catches_errors(tmp_path, fixtures, monkeypatch):
    a = analyze_file(fixtures / "nsis_setup.exe")
    c = g.suggest_config(a, "nsis_setup.exe")
    c.detection.script = "if ($true) { Write-Output 'x'"
    errors = chk.powershell_syntax(c, a)
    assert errors and "Detect.ps1" in errors[0]
