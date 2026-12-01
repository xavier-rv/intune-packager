@echo off
rem Genera dist\IntunePackager\IntunePackager.exe (carpeta, arranque rapido) y dist\IntunePackager.exe (un solo fichero)
setlocal
cd /d "%~dp0"
where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
if not exist ".build-venv\Scripts\python.exe" %PY% -m venv .build-venv || goto :error
".build-venv\Scripts\python.exe" -m pip install -q --upgrade pip || goto :error
".build-venv\Scripts\python.exe" -m pip install -q -r requirements.txt pyinstaller || goto :error
set "ONEDIR=1"
".build-venv\Scripts\pyinstaller.exe" packaging\IntunePackager.spec --noconfirm --clean --distpath dist --workpath build-dir || goto :error
set "ONEDIR="
".build-venv\Scripts\pyinstaller.exe" packaging\IntunePackager.spec --noconfirm --clean --distpath dist-one --workpath build-one || goto :error
echo.
echo Listo: dist\IntunePackager\IntunePackager.exe  (carpeta)  y  dist-one\IntunePackager.exe  (un solo fichero)
pause
exit /b 0
:error
echo ERROR al compilar
pause
exit /b 1
