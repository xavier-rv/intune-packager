"""Genera tests/fixtures/hang_setup.exe: un "instalador" que nunca termina (simula uno que espera
una ventana invisible, como ATLAS.ti). Sirve para comprobar los límites de tiempo de verdad.
Requiere x86_64-w64-mingw32-gcc y windres (solo para regenerarlo).
    python tests/fixtures/build_hang_fixture.py
"""
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
SRC = r"""
#include <windows.h>
int main(void) {
    /* Un proceso hijo para comprobar que se cierra todo el árbol */
    STARTUPINFOA si = { sizeof(si) }; PROCESS_INFORMATION pi;
    char cmd[] = "cmd.exe /c ping -n 99999 127.0.0.1 >nul";
    CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    Sleep(INFINITE);
    return 0;
}
"""
RC = r"""
1 VERSIONINFO
FILEVERSION 1,0,0,0
PRODUCTVERSION 1,0,0,0
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "Intune Packager Tests"
      VALUE "FileDescription", "Instalador que se cuelga"
      VALUE "ProductName", "Hang Test App"
      VALUE "ProductVersion", "1.0.0.0"
      VALUE "FileVersion", "1.0.0.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"""

with tempfile.TemporaryDirectory() as tmp:
    t = Path(tmp)
    (t / "h.c").write_text(SRC)
    (t / "v.rc").write_text(RC)
    subprocess.run(["x86_64-w64-mingw32-windres", "v.rc", "-O", "coff", "-o", "v.o"], cwd=t, check=True)
    subprocess.run(["x86_64-w64-mingw32-gcc", "-Os", "-s", "h.c", "v.o", "-o", str(HERE / "hang_setup.exe")],
                   cwd=t, check=True)
print(HERE / "hang_setup.exe")
