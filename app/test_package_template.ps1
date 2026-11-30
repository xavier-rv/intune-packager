<#
    Prueba de extremo a extremo del paquete .intunewin, reproduciendo lo que hace Intune:
      1. Descifra y verifica el .intunewin (HMAC + SHA-256) y lo extrae
      2. Comprueba que la aplicación NO se detecta antes de instalar
      3. Ejecuta el comando de instalación COMO SYSTEM y con límite de tiempo
      4. Comprueba la regla de detección (como SYSTEM si es un script)
      5. Desinstala y comprueba que deja de detectarse
    El progreso y el resultado se escriben en sandbox-result.json; los logs, en sandbox-logs\.
    Ejecutar como administrador (Windows Sandbox: Test-InSandbox.wsb, o una VM de pruebas).
    Generado por Intune Packager para: __APP_COMMENT__
#>
param(
    [string]$PackagePath = (Join-Path $PSScriptRoot __INTUNEWIN__),
    [int]$TimeoutMinutes = __TIMEOUT__,
    [ValidateSet('System', 'CurrentUser')][string]$RunAs = 'System',
    [string]$ResultPath = (Join-Path $PSScriptRoot 'sandbox-result.json'),
    [string]$LogOutput = (Join-Path $PSScriptRoot 'sandbox-logs'),
    [string]$WorkDir = (Join-Path $env:ProgramData 'IntunePackagerTest'),
    [switch]$SkipUninstall
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$AppName          = __APP__
$InstallCommand   = __INSTALL__
$UninstallCommand = __UNINSTALL__
$SuccessCodes     = @(__SUCCESS_CODES__)
$TimeoutExitCode  = 1460
$DetectScript     = Join-Path $PSScriptRoot 'Detect.ps1'
$ImeLogs          = Join-Path $env:ProgramData 'Microsoft\IntuneManagementExtension\Logs'
$TestStart        = Get-Date

$Report = [ordered]@{
    App = $AppName; Status = 'running'; RunAs = $RunAs; TimeoutMinutes = $TimeoutMinutes
    Computer = $env:COMPUTERNAME; Started = $TestStart.ToString('s'); Updated = $null
    Current = $null; Steps = @(); Verdict = ''; Hint = ''; Processes = @()
}

function Save-Report {
    $Report.Updated = (Get-Date).ToString('s')
    try { $Report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $ResultPath -Encoding UTF8 } catch { }
}

function Start-Step([string]$Name) {
    $script:StepStart = Get-Date
    $Report.Current = $Name
    Save-Report
    Write-Host ("...  {0}" -f $Name) -ForegroundColor Cyan
}

function Step([string]$Name, $Ok, [string]$Detail = '') {
    $secs = if ($script:StepStart) { [math]::Round(((Get-Date) - $script:StepStart).TotalSeconds, 1) } else { 0 }
    $Report.Steps += [pscustomobject]@{ Name = $Name; Ok = [bool]$Ok; Detail = $Detail; Seconds = $secs }
    $Report.Current = $null
    Save-Report
    $label = if ($Ok) { 'OK   ' } else { 'FALLO' }
    $color = if ($Ok) { 'Green' } else { 'Red' }
    Write-Host ("[{0}] {1}  {2}  ({3} s)" -f $label, $Name, $Detail, $secs) -ForegroundColor $color
}

function Save-Logs {
    try {
        $null = New-Item -ItemType Directory -Path $LogOutput -Force
        if (Test-Path $ImeLogs) {
            Get-ChildItem -Path $ImeLogs -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -ge $TestStart } |
                ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $LogOutput -Force }
        }
        Get-ChildItem -Path (Join-Path $env:WINDIR 'Temp'), $env:TEMP -Filter *.log -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $TestStart } |
            Sort-Object LastWriteTime -Descending | Select-Object -First 10 |
            ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $LogOutput -Force }
        Get-ChildItem -Path $WorkDir -Filter '*.txt' -ErrorAction SilentlyContinue |
            ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $LogOutput -Force }
    } catch { }
}

function Finish([string]$Hint = '') {
    $failed = @($Report.Steps | Where-Object { -not $_.Ok })
    $Report.Status = if ($failed.Count -eq 0) { 'passed' } else { 'failed' }
    if ($Hint) { $Report.Hint = $Hint }
    $Report.Verdict = if ($failed.Count -eq 0) { 'El paquete se instala, se detecta y se desinstala correctamente.' }
                      else { 'Falló: ' + $failed[0].Name }
    $Report.Current = $null
    Save-Logs
    Save-Report
    Write-Host ''
    if ($Report.Status -eq 'passed') { Write-Host 'PRUEBA SUPERADA' -ForegroundColor Green }
    else {
        Write-Host ('PRUEBA FALLIDA: ' + $failed[0].Name) -ForegroundColor Red
        if ($Report.Hint) { Write-Host $Report.Hint -ForegroundColor Yellow }
    }
    Write-Host "Resultado: $ResultPath"
    Write-Host "Logs:      $LogOutput"
    exit ([int]($Report.Status -ne 'passed'))
}

function Get-ProcessTree([int]$RootId) {
    $all = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $seen = @{}
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($RootId)
    while ($queue.Count -gt 0) {
        $id = [int]$queue.Dequeue()
        if ($seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $all | Where-Object { $_.ProcessId -eq $id }
        $all | Where-Object { $_.ParentProcessId -eq $id -and $_.ProcessId -ne $id } |
            ForEach-Object { $queue.Enqueue([int]$_.ProcessId) }
    }
}

function Stop-Tree([int]$RootId) {
    $tree = @(Get-ProcessTree $RootId)
    $names = @($tree | ForEach-Object { '{0} (PID {1}): {2}' -f $_.Name, $_.ProcessId, $_.CommandLine })
    [array]::Reverse($tree)
    foreach ($t in $tree) { Stop-Process -Id $t.ProcessId -Force -ErrorAction SilentlyContinue }
    return $names
}

function Invoke-PackageCommand([string]$CommandLine, [string]$Label, [int]$Minutes) {
    $out = Join-Path $WorkDir ($Label + '.txt')
    Remove-Item -LiteralPath $out -ErrorAction SilentlyContinue
    $arg = '/c "' + $CommandLine + ' > "' + $out + '" 2>&1"'
    $result = @{ ExitCode = $null; TimedOut = $false; Output = ''; Processes = @() }
    if ($RunAs -eq 'System') {
        # Igual que Intune: proceso de SYSTEM, sin escritorio visible
        $task = 'IntunePackagerTest_' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $arg -WorkingDirectory $Content
        $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes ($Minutes + 10)) `
            -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings -Force | Out-Null
        try {
            Start-ScheduledTask -TaskName $task
            $deadline = (Get-Date).AddMinutes($Minutes)
            while ($true) {
                Start-Sleep -Seconds 2
                $state = (Get-ScheduledTask -TaskName $task).State
                $last = [int64](Get-ScheduledTaskInfo -TaskName $task).LastTaskResult
                $running = ("$state" -in 'Running', 'Queued') -or $last -in 267009, 267011
                if (-not $running) { $result.ExitCode = $last; break }
                if ((Get-Date) -gt $deadline) {
                    $root = Get-CimInstance Win32_Process -Filter "Name='cmd.exe'" -ErrorAction SilentlyContinue |
                        Where-Object { $_.CommandLine -and $_.CommandLine.Contains($out) } | Select-Object -First 1
                    if ($root) { $result.Processes = Stop-Tree $root.ProcessId }
                    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
                    $result.TimedOut = $true
                    break
                }
            }
        } finally {
            Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        }
    } else {
        $p = Start-Process -FilePath 'cmd.exe' -ArgumentList $arg -WorkingDirectory $Content -PassThru -WindowStyle Hidden
        $null = $p.Handle
        if ($p.WaitForExit($Minutes * 60000)) { $p.WaitForExit(); $result.ExitCode = $p.ExitCode }
        else { $result.Processes = Stop-Tree $p.Id; $result.TimedOut = $true }
    }
    if (Test-Path -LiteralPath $out) { $result.Output = (Get-Content -LiteralPath $out -Raw -ErrorAction SilentlyContinue) }
    return $result
}

function Test-Detected {
__DETECTION__
}

function Describe-Run($r, [string]$What) {
    if ($r.TimedOut) {
        $Report.Processes = @($r.Processes)
        return @{ Ok = $false; Detail = "no terminó en $TimeoutMinutes min (se cerraron sus procesos)";
                  Hint = "El $What se quedó esperando. Casi siempre es una ventana que nadie ve (Intune lo ejecuta como SYSTEM): " +
                         'parámetros silenciosos incorrectos, licencia por aceptar o un asistente propio. Revisa sandbox-logs y la lista de procesos.' }
    }
    if ($r.ExitCode -eq $TimeoutExitCode) {
        return @{ Ok = $false; Detail = 'el wrapper lo cortó por tiempo (código 1460)';
                  Hint = "El $What no terminó dentro del límite del wrapper. En sandbox-logs está el log *_Install.log con los procesos que quedaron vivos." }
    }
    $ok = $r.ExitCode -in $SuccessCodes
    $hint = if ($ok) { '' } else { "El $What devolvió el código $($r.ExitCode). Revisa sandbox-logs (log del wrapper y del instalador)." }
    return @{ Ok = $ok; Detail = "código $($r.ExitCode)"; Hint = $hint }
}

# ------------------------------------------------------------------ 1. preparación
Save-Report
if ($RunAs -eq 'System') {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Start-Step 'Permisos de administrador'
        Step 'Permisos de administrador' $false 'ejecuta PowerShell como administrador'
        Finish 'Para instalar como SYSTEM (igual que Intune) la prueba necesita permisos de administrador.'
    }
}
if (Test-Path $WorkDir) { Remove-Item $WorkDir -Recurse -Force }
$null = New-Item -ItemType Directory -Path $WorkDir
$null = New-Item -ItemType Directory -Path $ImeLogs -Force    # para que el wrapper deje ahí sus logs

Start-Step 'Descifrar y verificar el .intunewin'
try {
    $outer = [System.IO.Compression.ZipFile]::OpenRead($PackagePath)
    try {
        $sr = New-Object System.IO.StreamReader($outer.GetEntry('IntuneWinPackage/Metadata/Detection.xml').Open())
        [xml]$meta = $sr.ReadToEnd(); $sr.Close()
        $encPath = Join-Path $WorkDir 'content.bin'
        $in = $outer.GetEntry('IntuneWinPackage/Contents/IntunePackage.intunewin').Open()
        $fo = [System.IO.File]::Create($encPath); $in.CopyTo($fo); $fo.Close(); $in.Close()
    } finally { $outer.Dispose() }
    $info = $meta.ApplicationInfo.EncryptionInfo
    $fs = [System.IO.File]::OpenRead($encPath)
    try {
        $fs.Position = 32
        $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, [Convert]::FromBase64String($info.MacKey))
        $macOk = [Convert]::ToBase64String($hmac.ComputeHash($fs)) -eq $info.Mac
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Key = [Convert]::FromBase64String($info.EncryptionKey)
        $aes.IV = [Convert]::FromBase64String($info.InitializationVector)
        $fs.Position = 48
        $zipPath = Join-Path $WorkDir 'content.zip'
        $cs = New-Object System.Security.Cryptography.CryptoStream($fs, $aes.CreateDecryptor(), 'Read')
        $zo = [System.IO.File]::Create($zipPath); $cs.CopyTo($zo); $zo.Close(); $cs.Close()
    } finally { $fs.Dispose() }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $zs = [System.IO.File]::OpenRead($zipPath)
    try { $shaOk = [Convert]::ToBase64String($sha.ComputeHash($zs)) -eq $info.FileDigest } finally { $zs.Dispose() }
    $Content = Join-Path $WorkDir 'content'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zipPath, $Content)
    $setup = Join-Path $Content $meta.ApplicationInfo.SetupFile
    $okPkg = $macOk -and $shaOk -and (Test-Path -LiteralPath $setup)
    Step 'Descifrar y verificar el .intunewin' $okPkg ("HMAC {0} · SHA-256 {1} · {2}" -f $macOk, $shaOk, $meta.ApplicationInfo.SetupFile)
    Remove-Item -LiteralPath $encPath, $zipPath -Force -ErrorAction SilentlyContinue
    if (-not $okPkg) { Finish 'El .intunewin está dañado: vuelve a generarlo.' }
} catch {
    Step 'Descifrar y verificar el .intunewin' $false $_.Exception.Message
    Finish 'No se pudo abrir el paquete. ¿Está Test-Package.ps1 en la misma carpeta que el .intunewin?'
}

# ------------------------------------------------------------------ 2. detección previa
Start-Step 'Detección previa (no debe estar instalada)'
$pre = Test-Detected
Step 'Detección previa (no debe estar instalada)' (-not $pre) ($(if ($pre) { 'ya se detecta antes de instalar' } else { 'no detectada' }))
if ($pre) { Finish 'La regla de detección encuentra la aplicación antes de instalarla: o ya estaba instalada o la regla es demasiado amplia (Intune no la instalaría nunca).' }

# ------------------------------------------------------------------ 3. instalación
Start-Step 'Instalación'
$r = Invoke-PackageCommand $InstallCommand 'instalacion' $TimeoutMinutes
$d = Describe-Run $r 'instalador'
Step 'Instalación' $d.Ok $d.Detail
if (-not $d.Ok) { Finish $d.Hint }

Start-Step 'Detección tras instalar'
$post = Test-Detected
Step 'Detección tras instalar' $post ($(if ($post) { 'detectada' } else { 'NO detectada' }))
if (-not $post) { Finish 'La instalación terminó bien pero la regla de detección no encuentra la aplicación: Intune la marcaría como fallida y la reintentaría. Revisa la regla de detección.' }

# ------------------------------------------------------------------ 4. desinstalación
if (-not $SkipUninstall) {
    Start-Step 'Desinstalación'
    $r = Invoke-PackageCommand $UninstallCommand 'desinstalacion' $TimeoutMinutes
    $d = Describe-Run $r 'desinstalador'
    Step 'Desinstalación' $d.Ok $d.Detail
    if (-not $d.Ok) { Finish $d.Hint }
    Start-Step 'Detección tras desinstalar (no debe detectarse)'
    $gone = -not (Test-Detected)
    Step 'Detección tras desinstalar (no debe detectarse)' $gone ($(if ($gone) { 'ya no se detecta' } else { 'sigue detectándose' }))
    if (-not $gone) { Finish 'Tras desinstalar se sigue detectando: la desinstalación no funciona o la regla de detección no es la adecuada.' }
}
Finish
