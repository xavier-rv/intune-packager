"""Sube un fichero grande desde Microsoft Edge (real) a la app empaquetada y comprueba que no hay «error de red».

    python tests/e2e_edge_upload.py http://127.0.0.1:8802 600
Se usa en la compilación de GitHub (Windows trae Edge); no forma parte de la batería de pytest.
"""
import os
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

url, size_mb = sys.argv[1], int(sys.argv[2])
fixtures = Path(__file__).parent / "fixtures"

with tempfile.TemporaryDirectory() as tmp:
    big = Path(tmp) / "datos.cab"
    block = os.urandom(8 * 1024 * 1024)
    with open(big, "wb") as f:
        for i in range(size_mb // 8):
            f.write(block[i % 97:] + block[:i % 97])
    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge")
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
        t = time.time()
        page.set_input_files("#fileInput", [str(fixtures / "sample.msi"), str(big)])
        page.wait_for_selector('[data-panel="2"]:not(.hidden), .toast.error', timeout=900_000)
        secs = time.time() - t
        toast = page.query_selector(".toast.error")
        if toast:
            print("ERROR EN LA SUBIDA:", toast.inner_text())
            sys.exit(1)
        print(f"Subida de {size_mb} MB desde Edge OK en {secs:.1f} s; instalador detectado: {page.inner_text('#aName')}")
        assert page.inner_text("#aName") == "Contoso Demo App"
        assert not errors, errors
        browser.close()
