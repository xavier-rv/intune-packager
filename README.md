# Intune Packager

Aplicación web local que coge **cualquier instalador** y deja preparado todo lo necesario para publicarlo en **Microsoft Intune** como aplicación Win32.

## Qué hace

1. **Cargar**: arrastra ficheros, una carpeta o un ZIP. Admite `.exe`, `.msi`, `.msp`, `.msix/.appx`, `.ps1`, `.cmd/.bat`, `.vbs`, `.reg` y `.zip`.
2. **Analizar**:
   - EXE: versión, editor, arquitectura, nivel de elevación, firma Authenticode (firmante, emisor, caducidad) y framework del instalador (Inno Setup, NSIS, WiX Burn, InstallShield, Advanced Installer, Squirrel, InstallAware…) con sus parámetros silenciosos.
   - MSI: ProductCode, UpgradeCode, PackageCode, versión, contexto (ALLUSERS), arquitectura, servicios y reinicio. Lo lee directamente, sin necesitar Windows.
   - MSIX: identidad, editor y versión.
   - **Bundles WiX Burn** (instaladores con varios paquetes dentro): lee su manifiesto, avisa si el asistente del fabricante puede ignorar el modo silencioso y permite **extraer el instalador interno** (MSI/EXE) para desplegarlo directamente, aplicando las propiedades del bundle y omitiendo las que solo tienen sentido dentro de él (p. ej. `ARPSYSTEMCOMPONENT`).
3. **Configurar**: rellena automáticamente los comandos, la regla de detección (MSI, fichero, registro o script), los requisitos y los códigos de retorno. Muestra en directo los scripts que va a generar.
4. **Probar**: más de 35 pruebas automáticas, entre ellas los límites de Intune (30 GB, 1024 caracteres por comando, MAX_PATH), la coherencia de contexto y arquitectura, que la detección sea válida, los códigos de retorno, que no se cuelen secretos, la firma y la sintaxis PowerShell. Un error bloquea el empaquetado.
5. **Empaquetar**: crea el `.intunewin` (en formato compatible con IntuneWinAppUtil: AES-256-CBC más HMAC-SHA256), lo descifra de nuevo y lo **verifica**. Después genera:
   - `Install.ps1` / `Uninstall.ps1`: wrapper con log en `IntuneManagementExtension\Logs`, relanzado en 64 bits y desinstalación automática a partir del registro.
   - `Detect.ps1`: script de detección.
   - `Upload-ToIntune.ps1`: crea la app en Intune con el módulo IntuneWin32App.
   - `win32LobApp.json`: cuerpo para Microsoft Graph.
   - `Start-SandboxTest.cmd` + `Test-InSandbox.wsb` + `Test-Package.ps1`: prueba completa en Windows Sandbox (descifra el paquete, instala, detecta, desinstala y vuelve a comprobar la detección).
   - `README.md` con los valores para el portal y `report.json`.

## Límites de tiempo y prueba real de instalación

- **El wrapper siempre tiene límite de tiempo** (por defecto 30 min, configurable y siempre por debajo del máximo de Intune). Si el instalador no termina, anota en el log qué procesos siguen vivos y con qué línea de comandos, copia los logs recientes del instalador, cierra todo el árbol de procesos y devuelve **1460 (ERROR_TIMEOUT)**. Así Intune muestra un fallo claro en lugar de quedarse en "Instalando".
- **Prueba real de instalación** (`Test-Package.ps1`, en Windows Sandbox con un clic o en cualquier VM): descifra el `.intunewin`, instala **como SYSTEM** (igual que Intune), comprueba la detección (también como SYSTEM), desinstala y vuelve a comprobarla. Todo con límite de tiempo. El progreso y el resultado se ven en la app, y los logs quedan en `sandbox-logs\`.
- En cada compilación, GitHub ejecuta esta prueba de verdad en Windows con un MSI y con un instalador que se cuelga a propósito.

## Arranque

### Con el ejecutable (recomendado)
Descarga la **carpeta** `IntunePackager`, **descomprímela** (no la ejecutes desde dentro del ZIP) y haz doble clic en **`IntunePackager.exe`**. Se abre como **aplicación de escritorio**, en su propia ventana (motor Microsoft Edge WebView2, incluido en Windows 10/11). No necesita Python, ni instalación, ni navegador, ni Internet: funciona igual con VPN o proxy.

- La versión en **carpeta** arranca rápido. También hay una de **un solo `.exe`**, más cómoda de copiar pero más lenta al abrir, porque se descomprime en `%TEMP%` en cada ejecución y el antivirus la revisa entera cada vez.
- Las descargas usan el diálogo «Guardar como» de Windows, y el botón «Abrir carpeta» muestra el paquete en el Explorador.
- Los datos se guardan en `%LOCALAPPDATA%\IntunePackager\data`.
- **Registro de diagnóstico:** `%LOCALAPPDATA%\IntunePackager\intune-packager.log`. Incluye los tiempos de cada fase del arranque y datos del entorno (proxy, versión de WebView2, políticas de Edge), útiles si algo va lento o falla.
- Si la ventana tarda más de un minuto en cargar, la app **pregunta** si seguir esperando o abrir el navegador; nunca cambia por su cuenta.
- En el navegador (`--browser` o por elección), la app sigue activa mientras la pestaña esté abierta y se cierra sola unos minutos después de cerrarla. Cerrar el mensaje informativo no la detiene.
- Cada subida de ficheros queda registrada (tamaño, tiempo y cómo terminó), útil para diagnosticar cortes de conexión.
- Opciones: `--browser` (abrir en el navegador) y `--server` (solo el servidor, para automatización).

### Cómo se genera `IntunePackager.exe`
- **En cualquier Windows con Python 3.10 o superior:** doble clic en `build_exe.bat`. Genera la carpeta `dist\IntunePackager\` (arranque rápido) y `dist-one\IntunePackager.exe` (un solo fichero); se pueden copiar a cualquier otro equipo, que ya no necesitará Python.
- **Automáticamente en GitHub:** el workflow `.github/workflows/build-exe.yml` lo compila en Windows en cada push. Antes pasa todas las pruebas (incluida la sintaxis PowerShell real) y una prueba de humo del propio `.exe`. El resultado se descarga como artefacto, o como release si creas una etiqueta `v*`.

### Sin compilar
- **Windows:** `start.bat` (necesita Python 3.10 o superior).
- **Linux o macOS:** `./start.sh`.

Al ejecutarla en Windows se activan además la validación real de la firma (`Get-AuthenticodeSignature`), el análisis sintáctico de los scripts con PowerShell y el botón para lanzar Windows Sandbox.

## Pruebas automatizadas

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Más de 220 pruebas:

- **Analizadores**: MSI real, EXE con y sin firma, MSIX, scripts y ficheros corruptos.
- **Formato `.intunewin`**: descifrado con una implementación independiente, detección de manipulaciones y ficheros grandes.
- **Pre-flight**: todas las reglas de comprobación.
- **API completa**: incluida la protección contra path traversal y zip-slip.
- **Estructura de todos los scripts PowerShell** en todas las combinaciones de instalador, detección, wrapper y contexto, con nombres hostiles y pruebas de inyección de código.
- **Sintaxis real con PowerShell**: se ejecuta solo si hay `pwsh` o `powershell` instalado.
- **Interfaz en navegador real**: requiere `pip install playwright` y `playwright install chromium`.
