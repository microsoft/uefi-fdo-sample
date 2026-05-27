# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# escape=`
FROM mcr.microsoft.com/windows/server:ltsc2022

SHELL ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"]

# 1) Create tools directory
RUN New-Item -ItemType Directory -Force C:\temp\tools | Out-Null

# 2) Install Python (3.14.2 release)
RUN Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.14.2/python-3.14.2-amd64.exe' -OutFile 'C:\temp\tools\python-3.14.2-amd64.exe' ; `
    Start-Process -FilePath 'C:\temp\tools\python-3.14.2-amd64.exe' -ArgumentList '/quiet Include_pip=1 InstallAllUsers=1 PrependPath=1' -Wait ; `
    setx /M PATH ($env:PATH + ';C:\Program Files\Python314;C:\Program Files\Python314\Scripts') ; `
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') ; `
    python --version ; `
    pip --version ; `
    python -m pip install --upgrade pip --no-cache-dir

# 3) Install VS Build Tools bootstrapper + selected components (x86.x64 toolset for x64 builds)
RUN $ErrorActionPreference='Stop'; `
    $env:TEMP='C:\temp'; $env:TMP='C:\temp'; `
    New-Item -ItemType Directory -Force -Path 'C:\temp','C:\temp\tools' | Out-Null; `
    Invoke-WebRequest -Uri 'https://aka.ms/vs/17/release/vs_buildtools.exe' -OutFile 'C:\temp\tools\vs_buildtools.exe'; `
    $vsargs=@( `
      '--passive','--wait','--norestart','--nocache', `
      '--installPath','C:\BuildTools', `
      '--add','Microsoft.VisualStudio.Component.VC.Redist.14.Latest', `
      '--add','Microsoft.VisualStudio.ComponentGroup.NativeDesktop.Core', `
      '--add','Microsoft.VisualStudio.Component.VC.CMake.Project', `
      '--add','Microsoft.VisualStudio.Component.VC.CoreBuildTools', `
      '--add','Microsoft.VisualStudio.Component.VC.Tools.x86.x64', `
      '--add','Microsoft.VisualStudio.Component.Windows11SDK.22621', `
      '--add','Microsoft.VisualStudio.Component.VC.Tools.ARM', `
      '--add','Microsoft.VisualStudio.Component.VC.Tools.ARM64', `
      '--add','Microsoft.VisualStudio.Component.TestTools.BuildTools', `
      '--add','Microsoft.VisualStudio.Component.VC.ASAN', `
      '--add','Microsoft.VisualStudio.Component.VC.ATLMFC', `
      '--add','Microsoft.VisualStudio.Component.VC.CLI.Support', `
      '--add','Microsoft.VisualStudio.Component.VC.Modules.x86.x64', `
      '--add','Microsoft.VisualStudio.Component.VC.LlvmToolset' `
    ); `
    $p = Start-Process -FilePath 'C:\temp\tools\vs_buildtools.exe' -ArgumentList $vsargs -PassThru; `
    $last = Get-Date; `
    while (Get-Process -Id $p.Id -ErrorAction SilentlyContinue) { `
      if ((Get-Date) - $last -gt [TimeSpan]::FromSeconds(30)) { `
        Write-Host ('[{0}] VS BuildTools installer still running...' -f (Get-Date).ToString('s')); `
        $logs = Get-ChildItem -Path $env:TEMP -Filter 'dd_*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 3; `
        foreach ($l in $logs) { `
          Write-Host ('----- tail {0} (LastWrite {1}) -----' -f $l.Name, $l.LastWriteTime); `
          Get-Content -Path $l.FullName -Tail 60 -ErrorAction SilentlyContinue; `
        } `
        $last = Get-Date; `
      } `
      Start-Sleep -Seconds 5; `
    }; `
    $p.WaitForExit(); `
    $code = $p.ExitCode; `
    Write-Host '===== FINAL dd_*.log (latest 5) ====='; `
    Get-ChildItem -Path $env:TEMP -Filter 'dd_*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 5 | ForEach-Object { `
      Write-Host ('----- {0} -----' -f $_.FullName); `
      Get-Content $_.FullName -Tail 200 -ErrorAction SilentlyContinue; `
    }; `
    if ($code -ne 0 -and $code -ne 3010) { throw ('VS BuildTools installer failed with exit code ' + $code) } `
    else { Write-Host ('VS BuildTools install finished with exit code {0}' -f $code) }

# 4) Install Rust via rustup (x86_64-pc-windows-msvc) + toolchain + cargo tools
RUN Invoke-WebRequest -Uri 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe' -OutFile 'C:\temp\tools\rustup-init.exe' ; `
    Start-Process -FilePath 'C:\temp\tools\rustup-init.exe' -ArgumentList '-y' -Wait ; `
    setx /M PATH ($env:PATH + ';C:\Users\ContainerAdministrator\.cargo\bin') ; `
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') ; `
    rustup --version ; `
    rustup toolchain install stable ; `
    rustup default stable ; `
    rustup target add x86_64-unknown-uefi ; `
    rustc --version ; `
    cargo --version ; `
    cargo install cargo-make --version 0.37.24 ; `
    cargo make --version ; `
    cargo install cargo-tarpaulin --version 0.35.0 ; `
    cargo tarpaulin --version ; `
    rustup component add rust-src --toolchain stable

# 5) Install Git for Windows (64-bit, pinned)
RUN Invoke-WebRequest -Uri 'https://github.com/git-for-windows/git/releases/download/v2.52.0.windows.1/Git-2.52.0-64-bit.exe' -OutFile 'C:\temp\Git-2.52.0-64-bit.exe' ; `
    Start-Process -FilePath 'C:\temp\Git-2.52.0-64-bit.exe' -ArgumentList '/VERYSILENT','/NORESTART' -Wait ; `
    setx /M PATH ($env:PATH + ';C:\Program Files\Git\bin;C:\Program Files\Git\cmd') ; `
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') ; `
    git --version

# 6) Install Chocolatey
RUN Set-ExecutionPolicy Bypass -Scope Process -Force ; `
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072 ; `
    iex ((New-Object System.Net.WebClient).DownloadString('https://community.chocolatey.org/install.ps1')) ; `
    choco --version

# 7) Install pkgconfiglite + verify
RUN choco install pkgconfiglite -y ; `
    pkg-config --version

# 8) Install NASM (win64) for EDK2 X64 builds
RUN $NasmVersion = '2.16.01'; `
    $ZipUrl = 'https://www.nasm.us/pub/nasm/releasebuilds/{0}/win64/nasm-{0}-win64.zip' -f $NasmVersion; `
    $ZipPath = 'C:\temp\tools\nasm.zip'; `
    $InstallDir = 'C:\nasm'; `
    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath; `
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force;

WORKDIR C:\work
CMD ["powershell.exe", "-NoLogo"]