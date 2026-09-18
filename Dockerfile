# escape=`

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

FROM mcr.microsoft.com/windows/server:ltsc2022

SHELL ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';"]

# 1) Create tools directory
RUN New-Item -ItemType Directory -Force C:\temp\tools | Out-Null

# 2) Install Python (3.14.2 release)
RUN $OutFile = 'C:\temp\tools\python-3.14.2-amd64.exe'; `
    $expected = '9db919cefe30a0051658c600a9912acb0cd2b872aaf35842c9ec2bf401efa848'; `
    Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.14.2/python-3.14.2-amd64.exe' -OutFile $OutFile; `
    if ((Get-FileHash $OutFile -Algorithm SHA256).Hash -ne $expected) { throw "hash mismatch for $OutFile" }; `
    Start-Process -FilePath $OutFile -ArgumentList '/quiet Include_pip=1 InstallAllUsers=1 PrependPath=1' -Wait ; `
    setx /M PATH ($env:PATH + ';C:\Program Files\Python314;C:\Program Files\Python314\Scripts') ; `
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') ; `
    python --version ; `
    pip --version ; `
    python -m pip install --upgrade pip --no-cache-dir

COPY vslayout C:/vslayout

# 3a) Trust the VS layout's signing certificates BEFORE installing.
#     The base ltsc2022 image does not trust these roots and containers cannot
#     fetch roots from Windows Update, so offline verification of
#     vs_installer.opc fails with exit code 5003 / InvalidCertificate unless we
#     import the layout's certificates into the machine Root store first.
#     The layout ships these under C:\vslayout\certificates\*.cer:
#       - vs_installer_opc.RootCertificate.cer        (anchors vs_installer.opc)
#       - manifestRootCertificate.cer                 (anchors the manifest)
#       - manifestCounterSignRootCertificate.cer      (anchors the countersign)
RUN $ErrorActionPreference='Stop'; `
    $certDir = 'C:\vslayout\certificates'; `
    if (-not (Test-Path $certDir)) { throw ('Layout certificates folder not found at ' + $certDir) }; `
    $certs = Get-ChildItem -Path $certDir -Filter *.cer -File; `
    if (-not $certs -or $certs.Count -eq 0) { throw ('No .cer files found in ' + $certDir) }; `
    foreach ($c in $certs) { `
      Write-Host ('Importing certificate into Root store: ' + $c.Name); `
      certutil -addstore -f Root $c.FullName | Out-Null; `
      if ($LASTEXITCODE -ne 0) { throw ('certutil failed to import ' + $c.Name + ' (exit ' + $LASTEXITCODE + ')') } `
    }; `
    Write-Host ('Imported {0} certificate(s) into the Root store.' -f $certs.Count)

# 3b) Install VS Build Tools from the pre-built OFFLINE LAYOUT.
#    Online channel installs currently fail with exit code 5008 because the 3.x bootstrapper
#    cannot self-update the VS Installer engine to the feed-required 4.x version inside the
#    container. The layout bundles a matching (current) engine + all payloads, so the install
#    runs with --noWeb --noUpdateInstaller and NO engine self-update is attempted -> avoids 5008.
RUN $ErrorActionPreference='Stop'; `
    $env:TEMP='C:\temp'; $env:TMP='C:\temp'; `
    New-Item -ItemType Directory -Force -Path 'C:\temp','C:\temp\tools' | Out-Null; `
    $OutFile = 'C:\vslayout\vs_buildtools.exe'; `
    if (-not (Test-Path $OutFile)) { throw ('Layout bootstrapper not found at ' + $OutFile + '. Did the workflow stage the vslayout folder into the build context?') }; `
    $sig = Get-AuthenticodeSignature $OutFile; `
    if ($sig.Status -ne 'Valid') { throw ('Invalid signature on ' + $OutFile + ' : ' + $sig.Status) }; `
    if ($sig.SignerCertificate.Subject -notlike '*Microsoft Corporation*') { throw ('Unexpected signer: ' + $sig.SignerCertificate.Subject) }; `
    $vsargs=@( `
      '--passive','--wait','--norestart','--nocache','--noWeb','--noUpdateInstaller', `
      '--installPath','C:\BuildTools', `
      '--add','Microsoft.VisualStudio.Component.VC.Redist.14.Latest', `
      '--add','Microsoft.VisualStudio.ComponentGroup.NativeDesktop.Core', `
      '--add','Microsoft.VisualStudio.Component.VC.CMake.Project', `
      '--add','Microsoft.VisualStudio.Component.VC.CoreBuildTools', `
      '--add','Microsoft.VisualStudio.Component.VC.Tools.x86.x64', `
      '--add','Microsoft.VisualStudio.Component.Windows11SDK.22621', `
      '--add','Microsoft.VisualStudio.Component.VC.ASAN', `
      '--add','Microsoft.VisualStudio.Component.VC.Modules.x86.x64', `
      '--add','Microsoft.VisualStudio.Component.VC.Llvm.Clang' `
    ); `
    $p = Start-Process -FilePath $OutFile -ArgumentList $vsargs -PassThru; `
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

# 4) Install Rust via rustup (x86_64-pc-windows-msvc, rustup pinned to 1.29.0 (stable), toolchain pinned to 1.96.1(stable)) + cargo tools
RUN $OutFile = 'C:\temp\tools\rustup-init.exe'; `
    $expected = '86478e53f769379d7f0ebfa7c9aa97cb76ca92233f79aa2cc0dbee2efaac73c7'; `
    Invoke-WebRequest -Uri 'https://static.rust-lang.org/rustup/archive/1.29.0/x86_64-pc-windows-msvc/rustup-init.exe' -OutFile $OutFile; `
    if ((Get-FileHash $OutFile -Algorithm SHA256).Hash -ne $expected) { throw "hash mismatch for $OutFile" }; `
    Write-Host 'Install Rust via rustup (x86_64-pc-windows-msvc) + toolchain + cargo tools'; `
    Start-Process -FilePath $OutFile -ArgumentList '-y' -Wait ; `
    setx /M PATH ($env:PATH + ';C:\Users\ContainerAdministrator\.cargo\bin') ; `
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') ; `
    rustup --version ; `
    rustup toolchain install 1.96.1 ; `
    rustup default 1.96.1 ; `
    rustup target add x86_64-unknown-uefi ; `
    rustc --version ; `
    cargo --version ; `
    cargo install cargo-make --version 0.37.24 ; `
    cargo make --version ; `
    cargo install cargo-tarpaulin --version 0.35.0 ; `
    cargo tarpaulin --version ; `
    rustup component add rust-src --toolchain 1.96.1

# 5) Install Git for Windows (64-bit, pinned)
RUN $OutFile = 'C:\temp\Git-2.52.0-64-bit.exe'; `
    $expected = 'd8de7a3152266c8bb13577eab850ea1df6dccf8c2aa48be5b4a1c58b7190d62c'; `
    Invoke-WebRequest -Uri 'https://github.com/git-for-windows/git/releases/download/v2.52.0.windows.1/Git-2.52.0-64-bit.exe' -OutFile $OutFile ; `
    if ((Get-FileHash $OutFile -Algorithm SHA256).Hash -ne $expected) { throw "hash mismatch for $OutFile" }; `
    Start-Process -FilePath $OutFile -ArgumentList '/VERYSILENT','/NORESTART' -Wait ; `
    setx /M PATH ($env:PATH + ';C:\Program Files\Git\bin;C:\Program Files\Git\cmd') ; `
    $env:PATH = [Environment]::GetEnvironmentVariable('PATH','Machine') ; `
    git --version

# 6) Install NASM (win64) for EDK2 X64 builds
RUN $NasmVersion = '2.16.01'; `
    $ZipUrl = 'https://www.nasm.us/pub/nasm/releasebuilds/{0}/win64/nasm-{0}-win64.zip' -f $NasmVersion; `
    $ZipPath = 'C:\temp\tools\nasm.zip'; `
    $InstallDir = 'C:\nasm'; `
    $expected = '029eed31faf0d2c5f95783294432cbea6c15bf633430f254bb3c1f195c67ca3a'; `
    Invoke-WebRequest -Uri $ZipUrl -OutFile $ZipPath; `
    if ((Get-FileHash $ZipPath -Algorithm SHA256).Hash -ne $expected) { throw "hash mismatch for $ZipPath" }; `
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force;

WORKDIR C:\work
CMD ["powershell.exe", "-NoLogo"]
