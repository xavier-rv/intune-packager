import importlib
import io
import zipfile
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"

MSIX_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Contoso.Notes" Publisher="CN=Contoso Corp, O=Contoso, C=ES" Version="4.2.0.0" ProcessorArchitecture="x64"/>
  <Properties>
    <DisplayName>Contoso Notes</DisplayName>
    <PublisherDisplayName>Contoso Corp</PublisherDisplayName>
  </Properties>
</Package>
"""


@pytest.fixture
def fixtures():
    return FIXTURES


@pytest.fixture
def msix_file(tmp_path):
    p = tmp_path / "ContosoNotes.msix"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("AppxManifest.xml", MSIX_MANIFEST)
        z.writestr("app/notes.exe", b"MZ" + b"\0" * 100)
    return p


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Cliente HTTP con un directorio de datos aislado."""
    monkeypatch.setenv("INTUNE_PACKAGER_DATA", str(tmp_path / "data"))
    import app.jobs
    import app.main
    importlib.reload(app.jobs)
    importlib.reload(app.main)
    from fastapi.testclient import TestClient
    return TestClient(app.main.app)


def upload(client, *items):
    """items: (nombre, bytes | Path)"""
    files, paths = [], []
    for name, data in items:
        if isinstance(data, Path):
            data = data.read_bytes()
        files.append(("files", (Path(name).name, io.BytesIO(data))))
        paths.append(name)
    return client.post("/api/jobs", files=files, data={"paths": paths})
