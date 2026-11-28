@echo off
rem Genera dist\IntunePackager.exe (solo hace falta Python en el equipo que compila)
setlocal
cd /d "%~dp0"
where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
if not exist ".build-venv\Scripts\python.exe" %PY% -m venv .build-venv || goto :error
".build-venv\Scripts\python.exe" -m pip install -q --upgrade pip || goto :error
".build-venv\Scripts\python.exe" -m pip install -q -r requirements.txt pyinstaller || goto :error
".build-venv\Scripts\pyinstaller.exe" packaging\IntunePackager.spec --noconfirm --clean || goto :error
echo.
echo Listo: dist\IntunePackager.exe
pause
exit /b 0
:error
echo ERROR al compilar
pause
exit /b 1
