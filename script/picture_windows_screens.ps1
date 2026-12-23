# Walks through the installed Windows app as a person would, then takes a picture of every screen.
# It uses invented backups and values only. Run it on a throwaway computer, such as a hosted runner:
# it writes to the folder where Apple's apps keep backups, and refuses if that folder is there.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PackageFamilyName,
    [Parameter(Mandatory = $true)][string]$Pictures,
    [Parameter(Mandatory = $true)][string]$WorkRoot,
    [Parameter(Mandatory = $true)][string]$Python
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Drawing
Add-Type -Namespace TVTimeScreens -Name Native -MemberDefinition @"
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll")] public static extern bool MoveWindow(
    System.IntPtr window, int x, int y, int width, int height, bool repaint);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr window);
"@
[TVTimeScreens.Native]::SetProcessDPIAware() | Out-Null

$root = Split-Path $PSScriptRoot
$processName = "TVTimeRecovery.Windows"
$appleFolder = Join-Path $env:USERPROFILE "Apple"
$automation = [System.Windows.Automation.AutomationElement]
$descendants = [System.Windows.Automation.TreeScope]::Descendants

function Wait-AppWindow {
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        Start-Sleep -Milliseconds 500
        $process = Get-Process -Name $processName -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $process -and $process.MainWindowHandle -ne 0) {
            [TVTimeScreens.Native]::MoveWindow(
                $process.MainWindowHandle, 0, 0, 900, 1000, $true) | Out-Null
            [TVTimeScreens.Native]::SetForegroundWindow($process.MainWindowHandle) | Out-Null
            Start-Sleep -Seconds 2
            return $process
        }
    }
    throw "The Windows app did not open a window."
}

function Get-Control([string]$Id) {
    $condition = New-Object System.Windows.Automation.PropertyCondition(
        $automation::AutomationIdProperty, $Id)
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        $window = $automation::FromHandle($script:app.MainWindowHandle)
        $control = $window.FindFirst($descendants, $condition)
        if ($null -ne $control) { return $control }
        Start-Sleep -Milliseconds 300
    }
    throw "The Windows app did not show the control named $Id."
}

function Invoke-Control($Control) {
    $Control.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
    Start-Sleep -Milliseconds 900
}

function Open-Expander([string]$Id) {
    (Get-Control $Id).GetCurrentPattern(
        [System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand()
    Start-Sleep -Milliseconds 900
}

function Assert-Heading([string]$Expected) {
    $actual = (Get-Control "HeadingText").Current.Name
    if ($actual -cne $Expected) { throw "Expected the heading '$Expected', but found '$actual'." }
}

# A picture shows how a screen looks. This says what a screen reader would find on it, and stops if
# anything runs past the side of the window.
function Write-ScreenWords([string]$Name) {
    $window = $automation::FromHandle($script:app.MainWindowHandle)
    $side = $window.Current.BoundingRectangle.Right
    $words = New-Object System.Collections.Generic.List[string]
    foreach ($control in $window.FindAll(
        $descendants, [System.Windows.Automation.Condition]::TrueCondition)) {
        $current = $control.Current
        if ($current.Name -eq "" -or $current.BoundingRectangle.IsEmpty) { continue }
        if ($current.BoundingRectangle.Right -gt $side) {
            throw "On the screen $Name, '$($current.Name)' runs past the side of the window."
        }
        $kind = $current.ControlType.ProgrammaticName -replace "^ControlType\.", ""
        if ($kind -notin @("Window", "Pane", "TitleBar", "MenuBar", "MenuItem", "Image")) {
            $state = if ($current.IsEnabled) { "" } else { " (off)" }
            $words.Add("  ${kind}: $($current.Name)$state")
        }
    }
    Write-Host "Screen ${Name}:"
    $words | ForEach-Object { Write-Host $_ }
}

function Save-Picture([string]$Name) {
    $script:app.Refresh()
    if ($script:app.HasExited -or -not $script:app.Responding) {
        throw "The Windows app stopped before the picture named $Name."
    }
    Write-ScreenWords $Name
    $bounds = $automation::FromHandle(
        $script:app.MainWindowHandle).Current.BoundingRectangle
    $bitmap = New-Object System.Drawing.Bitmap([int]$bounds.Width, [int]$bounds.Height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen(
            [int]$bounds.Left, [int]$bounds.Top, 0, 0, $bitmap.Size)
        $bitmap.Save((Join-Path $Pictures "$Name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }
}

function Stop-App {
    if ($null -ne $script:app) {
        Stop-Process -Id $script:app.Id -Force -ErrorAction SilentlyContinue
        $script:app.WaitForExit(10000) | Out-Null
    }
    $script:app = $null
}

function Start-InstalledApp {
    Start-Process explorer.exe "shell:AppsFolder\$PackageFamilyName!App"
    $script:app = Wait-AppWindow
}

if (Test-Path -LiteralPath $appleFolder) {
    throw "This computer already has an Apple folder, so the invented backups were not written."
}
New-Item -ItemType Directory -Path $Pictures, $WorkRoot | Out-Null
if (Get-Command Set-DisplayResolution -ErrorAction SilentlyContinue) {
    Set-DisplayResolution -Width 1920 -Height 1080 -Force | Out-Null
}

$script:app = $null
try {
    # The installed app, from its first screen to the password.
    Start-InstalledApp
    Get-Control "FindButton" | Out-Null
    Save-Picture "01-start"
    Open-Expander "OtherSources"
    Save-Picture "02-start-other-files"
    Invoke-Control (Get-Control "ExportButton")
    Assert-Heading "Use a TV Time export"
    Save-Picture "03-export"
    Invoke-Control (Get-Control "SourceBackButton")
    Invoke-Control (Get-Control "DeletedAppButton")
    Save-Picture "04-help-deleted-app"
    Invoke-Control (Get-Control "HelpBackButton")
    Invoke-Control (Get-Control "FindButton")
    Get-Control "SearchedNote" | Out-Null
    Save-Picture "05-nothing-found"

    & $Python -I (Join-Path $PSScriptRoot "build_windows_backup_fixtures.py") `
        --root (Join-Path $appleFolder "MobileSync\Backup")
    if ($LASTEXITCODE -ne 0) { throw "The invented backups were not created." }
    Invoke-Control (Get-Control "LookAgainButton")
    Assert-Heading "Found a backup with TV Time in it"
    if ((Get-Control "SelectedName").Current.Name -cne "Synthetic iPhone") {
        throw "The app did not start with the backup that lists TV Time."
    }
    if ((Get-Control "RecoverButton").Current.IsEnabled) {
        throw "Recovery was offered before a password and a confirmation."
    }
    Save-Picture "06-found"
    Open-Expander "OtherBackupsExpander"
    Save-Picture "07-found-others"
    $buttons = New-Object System.Windows.Automation.PropertyCondition(
        $automation::ControlTypeProperty, [System.Windows.Automation.ControlType]::Button)
    $unencrypted = $automation::FromHandle($script:app.MainWindowHandle).FindAll(
        $descendants, $buttons) |
        Where-Object { $_.Current.Name.StartsWith("Use Old Synthetic iPhone.") }
    if (@($unencrypted).Count -ne 1) { throw "The other backups were not all listed." }
    Invoke-Control $unencrypted
    Assert-Heading "This backup can't be read"
    Save-Picture "08-found-unencrypted"
    Invoke-Control (Get-Control "FoundBackButton")
    Invoke-Control (Get-Control "FindButton")
    Invoke-Control (Get-Control "ForgottenButton")
    Save-Picture "09-help-password"
    Invoke-Control (Get-Control "HelpBackButton")
    Assert-Heading "Found a backup with TV Time in it"
    Stop-App

    # Later screens need drive encryption, which hosted computers don't have. A throwaway copy of
    # the same screens opens them with invented values.
    $copy = Join-Path $WorkRoot "app"
    Copy-Item -LiteralPath (Join-Path $root "windows\TVTimeRecovery.Windows") `
        -Destination $copy -Recurse
    Copy-Item -LiteralPath (Join-Path $root "global.json") -Destination $WorkRoot
    Copy-Item -Path (Join-Path $root "windows\TVTimeRecovery.Windows.Preview\*.cs") `
        -Destination $copy -Force
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $msbuild = & $vswhere -latest -products * -version "[17.0,18.0)" `
        -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\amd64\MSBuild.exe |
        Select-Object -First 1
    & $msbuild (Join-Path $copy "TVTimeRecovery.Windows.csproj") /restore /m:1 /nr:false `
        /p:Configuration=Release /p:Platform=x64 /p:RuntimeIdentifier=win-x64 `
        /p:WindowsPackageType=None /p:GenerateAppxPackageOnBuild=false `
        /verbosity:minimal | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "The copy for the later screens did not build." }
    $preview = @(Get-ChildItem -LiteralPath (Join-Path $copy "bin") -Recurse -File `
        -Filter "TVTimeRecovery.Windows.exe")
    if ($preview.Count -ne 1) { throw "The copy for the later screens was not one program." }
    $number = 10
    foreach ($screen in @(
        "found", "progress", "progress-export", "stop", "result", "result-empty",
        "failure-password", "failure-version", "failure-space"
    )) {
        Start-Process -FilePath $preview[0].FullName -ArgumentList $screen
        $script:app = Wait-AppWindow
        Save-Picture ("{0:00}-{1}" -f $number, $screen)
        Stop-App
        $number++
    }

    # The same first and last screens in the dark theme.
    $theme = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
    if (-not (Test-Path $theme)) { New-Item -Path $theme -Force | Out-Null }
    Set-ItemProperty -Path $theme -Name AppsUseLightTheme -Value 0 -Type DWord
    foreach ($screen in @("found", "result")) {
        Start-Process -FilePath $preview[0].FullName -ArgumentList $screen
        $script:app = Wait-AppWindow
        Save-Picture ("{0:00}-{1}-dark" -f $number, $screen)
        Stop-App
        $number++
    }
    Write-Host "Every Windows screen opened, and each has a picture."
} finally {
    Stop-App
    if (Test-Path -LiteralPath (Join-Path $appleFolder "MobileSync\Backup\synthetic-1")) {
        Remove-Item -LiteralPath $appleFolder -Recurse -Force
    }
}
