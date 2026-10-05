@echo on
REM Copyright (c) Microsoft Corporation.
REM Licensed under the MIT License.

setlocal EnableExtensions EnableDelayedExpansion

REM ===========================================================================
REM Layout this script assumes:
REM   C:\code                       - source tree copied in from the host
REM   C:\dev\codebuilding           - staging/build dir (cargo workspace root)
REM   C:\dev\lib                    - EDK2 + vcpkg libs (link inputs)
REM   C:\dev\include                - openssl headers
REM ===========================================================================

if not exist C:\dev\codebuilding mkdir C:\dev\codebuilding
if not exist C:\dev\lib          mkdir C:\dev\lib
if not exist C:\dev\include      mkdir C:\dev\include

REM ---------------------------------------------------------------------------
REM Fetch the two brotli submodules with ONLY the c/ tree.
REM
REM Cloned with plain `git clone` rather than `git submodule update`: the latter
REM checks out immediately, leaving no point at which to apply sparse-checkout
REM rules, so java/ go/ python/ research/ would be downloaded and then deleted.
REM --no-checkout + --filter=blob:none means no file contents are fetched until
REM the final `git checkout`, which honours the cone and pulls only c/ blobs.
REM ---------------------------------------------------------------------------
echo === Fetching brotli submodules ^(c/ only^) ===
git config --global core.longpaths true
cd /d C:\code
if errorlevel 1 (echo ERROR: missing C:\code & exit /b 1)

for %%S in (
  "third_party/edk2/MdeModulePkg/Library/BrotliCustomDecompressLib/brotli"
  "third_party/edk2/BaseTools/Source/C/BrotliCompress/brotli"
) do (
  set "SUB=%%~S"
  set "SUBWIN=!SUB:/=\!"
  set "PIN="

  REM Pinned commit recorded by the superproject (mode 160000 gitlink)
  for /f "tokens=3" %%H in ('git ls-tree HEAD "!SUB!"') do set "PIN=%%H"
  if not defined PIN (echo ERROR: no gitlink recorded for !SUB! & exit /b 1)

  git submodule init "!SUB!"
  if errorlevel 1 exit /b !errorlevel!

  if exist "!SUBWIN!\.git" (
    echo !SUB! already populated, skipping
  ) else (
    git clone --no-checkout --filter=blob:none https://github.com/google/brotli "!SUBWIN!"
    if errorlevel 1 exit /b !errorlevel!

    pushd "!SUBWIN!"
    git sparse-checkout init --cone
    git sparse-checkout set c
    git fetch --depth 1 origin !PIN!
    if errorlevel 1 (popd & exit /b 1)
    git checkout !PIN!
    if errorlevel 1 (popd & exit /b 1)
    popd
  )
)

REM ---------------------------------------------------------------------------
REM Init top-level submodules only -- NOT recursive, NOT shallow.
REM ---------------------------------------------------------------------------
echo === Initializing submodules ===
git config --global core.longpaths true
cd /d C:\code
if errorlevel 1 (echo ERROR: missing C:\code & exit /b 1)
git submodule update --init --jobs 8 --progress
if errorlevel 1 exit /b %errorlevel%

REM ---------------------------------------------------------------------------
REM Belt-and-braces: mark libspdm's cmocka submodule as "do not update" so that
REM it is never cloned from gitlab.com, even if some later step (or a local
REM tweak) runs `git submodule update --recursive`. Mirrors what the
REM uefi-fdo-sample-build-buddy.yml pipeline does.
REM ---------------------------------------------------------------------------
set "LIBSPDM_DIR=C:\code\third_party\edk2\SecurityPkg\DeviceSecurity\SpdmLib\libspdm"
if exist "%LIBSPDM_DIR%\.git" (
  echo === Disabling libspdm unit_test/cmockalib/cmocka submodule ===
  pushd "%LIBSPDM_DIR%"
  git config submodule.unit_test/cmockalib/cmocka.update none
  popd
)

echo --- Submodule status (after update): ---
git submodule status

REM Guard: fail loudly if cmocka ever gets pulled in (gitlab.com reachability
REM plus OSS-compliance surface). Should never trigger while non-recursive.
set "CMOCKA_DIR=C:\code\third_party\edk2\SecurityPkg\DeviceSecurity\SpdmLib\libspdm\unit_test\cmockalib\cmocka\src"
if exist "%CMOCKA_DIR%" (
  echo ERROR: cmocka source was fetched -- submodule init is recursing unexpectedly.
  exit /b 1
)

REM ---------------------------------------------------------------------------
REM Stage EDK2
REM ---------------------------------------------------------------------------
robocopy C:\code\third_party\edk2 C:\dev\codebuilding\edk2 /E /NFL /NDL /NJH /NJS /NP
if %errorlevel% GEQ 8 exit /b %errorlevel%

REM ---------------------------------------------------------------------------
REM Stage the uefi-rs workspace as the root cargo workspace
REM ---------------------------------------------------------------------------
robocopy C:\code\third_party\uefi-rs C:\dev\codebuilding /E /NFL /NDL /NJH /NJS /NP
if %errorlevel% GEQ 8 exit /b %errorlevel%

REM ---------------------------------------------------------------------------
REM Overlay fido-device-onboard-rs sub-crates referenced by the workspace
REM ---------------------------------------------------------------------------
for %%C in (client-linuxapp data-formats db http-wrapper manufacturing-client store util) do (
  robocopy C:\code\third_party\fido-device-onboard-rs\%%C C:\dev\codebuilding\%%C /E /NFL /NDL /NJH /NJS /NP
  if errorlevel 8 exit /b !errorlevel!
)

REM ---------------------------------------------------------------------------
REM Overlay rust-openssl crates referenced by [patch.crates-io]
REM ---------------------------------------------------------------------------
for %%C in (openssl openssl-sys openssl-macros) do (
  robocopy C:\code\third_party\%%C C:\dev\codebuilding\%%C /E /NFL /NDL /NJH /NJS /NP
  if errorlevel 8 exit /b !errorlevel!
)

REM ---------------------------------------------------------------------------
REM Overlay rand_core / getrandom / openssl-kdf
REM ---------------------------------------------------------------------------
robocopy C:\code\third_party\rand_core        C:\dev\codebuilding\rand_core   /E /NFL /NDL /NJH /NJS /NP
if %errorlevel% GEQ 8 exit /b %errorlevel%
robocopy C:\code\third_party\getrandom        C:\dev\codebuilding\getrandom   /E /NFL /NDL /NJH /NJS /NP
if %errorlevel% GEQ 8 exit /b %errorlevel%
robocopy C:\code\third_party\rust-openssl-kdf C:\dev\codebuilding\openssl-kdf /E /NFL /NDL /NJH /NJS /NP
if %errorlevel% GEQ 8 exit /b %errorlevel%

REM ---------------------------------------------------------------------------
REM Build EDK2 (X64 / VS2022)
REM ---------------------------------------------------------------------------
echo === Building EDK2 ===
cd /d C:\dev\codebuilding
set WORKSPACE=%CD%
set PACKAGES_PATH=%WORKSPACE%\edk2
set EDK_TOOLS_PATH=%WORKSPACE%\edk2\BaseTools
set EDK_TOOLS_BIN=%EDK_TOOLS_PATH%\Bin\Win32
set PATH=%PATH%;C:\nasm\nasm-2.16.01\
set NASM_PREFIX=C:\nasm\nasm-2.16.01\

REM Pick the newest installed MSVC toolset
set "VS2022_PREFIX="
for /f "delims=" %%D in ('dir /b /ad "C:\BuildTools\VC\Tools\MSVC" 2^>nul ^| sort /r') do (
  if not defined VS2022_PREFIX set "VS2022_PREFIX=C:\BuildTools\VC\Tools\MSVC\%%D\"
)
if not defined VS2022_PREFIX (
  echo ERROR: No MSVC toolset found under C:\BuildTools\VC\Tools\MSVC
  exit /b 1
)
echo Using MSVC toolset: %VS2022_PREFIX%

cd %WORKSPACE%\edk2
call "C:\BuildTools\Common7\Tools\VsDevCmd.bat" -host_arch=x64 -arch=x86
call edksetup.bat Rebuild VS2022
call build -a X64 -t VS2022 -p FdoLibsPkg\FdoLibsPkg.dsc
if errorlevel 1 exit /b %errorlevel%

echo "Copy EDKII libraries"
del c:\dev\lib\*.lib
del c:\dev\lib\*.a
echo === Copying EDK2 libraries ===

copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\FdoLibsPkg\Library\HttpBootFetchLib\HttpBootFetchLib\OUTPUT\HttpBootFetchLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\CryptoPkg\Library\BaseCryptLib\BaseCryptLib\OUTPUT\BaseCryptLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BaseDebugPrintErrorLevelLib\BaseDebugPrintErrorLevelLib\OUTPUT\BaseDebugPrintErrorLevelLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\CryptoPkg\Library\IntrinsicLib\IntrinsicLib\OUTPUT\BaseIntrinsicLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BaseLib\BaseLib\OUTPUT\BaseLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BaseMemoryLib\BaseMemoryLib\OUTPUT\BaseMemoryLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BasePcdLibNull\BasePcdLibNull\OUTPUT\BasePcdLibNull.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BasePrintLib\BasePrintLib\OUTPUT\BasePrintLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BaseRngLib\BaseRngLib\OUTPUT\BaseRngLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\NetworkPkg\Library\DxeHttpLib\DxeHttpLib\OUTPUT\DxeHttpLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\NetworkPkg\Library\DxeNetLib\DxeNetLib\OUTPUT\DxeNetLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\DxeServicesLib\DxeServicesLib\OUTPUT\DxeServicesLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\CryptoPkg\Library\OpensslLib\OpensslLibFull\OUTPUT\OpensslLibFull.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\StackCheckFailureHookLibNull\StackCheckFailureHookLibNull\OUTPUT\StackCheckFailureHookLibNull.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\StackCheckLibNull\StackCheckLibNull\OUTPUT\StackCheckLibNull.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\SecurityPkg\Library\Tpm2CommandLib\Tpm2CommandLib\OUTPUT\Tpm2CommandLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\SecurityPkg\Library\Tpm2DeviceLibTcg2\Tpm2DeviceLibTcg2\OUTPUT\Tpm2DeviceLibTcg2.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiApplicationEntryPoint\UefiApplicationEntryPoint\OUTPUT\UefiApplicationEntryPoint.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiBootServicesTableLib\UefiBootServicesTableLib\OUTPUT\UefiBootServicesTableLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiDebugLibConOut\UefiDebugLibConOut\OUTPUT\UefiDebugLibConOut.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiDevicePathLib\UefiDevicePathLib\OUTPUT\UefiDevicePathLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiFileHandleLib\UefiFileHandleLib\OUTPUT\UefiFileHandleLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiLib\UefiLib\OUTPUT\UefiLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiMemoryAllocationLib\UefiMemoryAllocationLib\OUTPUT\UefiMemoryAllocationLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiMemoryLib\UefiMemoryLib\OUTPUT\UefiMemoryLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\UefiRuntimeServicesTableLib\UefiRuntimeServicesTableLib\OUTPUT\UefiRuntimeServicesTableLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\StackCheckLib\StackCheckLib\OUTPUT\StackCheckLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\MdePkg\Library\BaseMemoryLibSse2\BaseMemoryLibSse2\OUTPUT\BaseMemoryLibSse2.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\NetworkPkg\Library\DxeHttpIoLib\DxeHttpIoLib\OUTPUT\DxeHttpIoLib.lib c:\dev\lib
copy %WORKSPACE%\Build\FdoLibs\DEBUG_VS2022\X64\NetworkPkg\Library\DxeDpcLib\DxeDpcLib\OUTPUT\DxeDpcLib.lib c:\dev\lib

mklink c:\dev\lib\libBaseCryptLib.a c:\dev\lib\BaseCryptLib.lib
mklink c:\dev\lib\libBaseRngLib.a c:\dev\lib\BaseRngLib.lib
mklink c:\dev\lib\libBaseMemoryLib.a c:\dev\lib\BaseMemoryLib.lib
mklink c:\dev\lib\libBaseMemoryLibSse2.a c:\dev\lib\BaseMemoryLibSse2.lib
mklink c:\dev\lib\libBaseLib.a c:\dev\lib\BaseLib.lib
mklink c:\dev\lib\libBaseDebugPrintErrorLevelLib.a c:\dev\lib\BaseDebugPrintErrorLevelLib.lib
mklink c:\dev\lib\libUefiDebugLibConOut.a c:\dev\lib\UefiDebugLibConOut.lib
mklink c:\dev\lib\libUefiBootServicesTableLib.a c:\dev\lib\UefiBootServicesTableLib.lib
mklink c:\dev\lib\libUefiMemoryLib.a c:\dev\lib\UefiMemoryLib.lib
mklink c:\dev\lib\libUefiMemoryAllocationLib.a c:\dev\lib\UefiMemoryAllocationLib.lib
mklink c:\dev\lib\libUefiRuntimeServicesTableLib.a c:\dev\lib\UefiRuntimeServicesTableLib.lib
mklink c:\dev\lib\libBasePrintLib.a c:\dev\lib\BasePrintLib.lib
mklink c:\dev\lib\libStackCheckFailureHookLibNull.a c:\dev\lib\StackCheckFailureHookLibNull.lib
mklink c:\dev\lib\libStackCheckLib.a c:\dev\lib\StackCheckLib.lib
mklink c:\dev\lib\libStackCheckLibNull.a c:\dev\lib\StackCheckLibNull.lib
mklink c:\dev\lib\libOpensslLibFull.a c:\dev\lib\OpensslLibFull.lib
mklink c:\dev\lib\crypto.lib c:\dev\lib\OpensslLibFull.lib
mklink c:\dev\lib\libcrypto.lib c:\dev\lib\OpensslLibFull.lib
mklink c:\dev\lib\libcrypto.a c:\dev\lib\OpensslLibFull.lib
mklink c:\dev\lib\liblibssl.a c:\dev\lib\OpensslLibFull.lib
mklink c:\dev\lib\libssl.a c:\dev\lib\OpensslLibFull.lib
mklink c:\dev\lib\libUefiLib.a c:\dev\lib\UefiLib.lib
mklink c:\dev\lib\libUefiApplicationEntryPoint.a c:\dev\lib\UefiApplicationEntryPoint.lib
mklink c:\dev\lib\libUefiDevicePathLib.a c:\dev\lib\UefiDevicePathLib.lib
mklink c:\dev\lib\libDxeHttpLib.a c:\dev\lib\DxeHttpLib.lib
mklink c:\dev\lib\libDxeNetLib.a c:\dev\lib\DxeNetLib.lib
mklink c:\dev\lib\libHttpBootFetchLib.a c:\dev\lib\HttpBootFetchLib.lib
mklink c:\dev\lib\libTpm2CommandLib.a c:\dev\lib\Tpm2CommandLib.lib
mklink c:\dev\lib\libTpm2DeviceLibTcg2.a c:\dev\lib\Tpm2DeviceLibTcg2.lib
mklink c:\dev\lib\libDxeServicesLib.a c:\dev\lib\DxeServicesLib.lib
mklink c:\dev\lib\libDxeHttpIoLib.a c:\dev\lib\DxeHttpIoLib.lib
mklink c:\dev\lib\libDxeDpcLib.a c:\dev\lib\DxeDpcLib.lib

echo == Copying vcpkg configuration ===
robocopy C:\code\third_party\vcpkg\installed\lib C:\dev\lib /E /NFL /NDL /NJH /NJS /NP
if %errorlevel% GEQ 8 exit /b %errorlevel%

echo === Copying openssl headers ===
cd /d C:\dev\include
if exist openssl rmdir /s /q openssl
robocopy "C:\dev\codebuilding\edk2\CryptoPkg\Library\OpensslLib\OpensslGen\include\openssl" "openssl" /E /SL /NFL /NDL /NJH /NJS /NP
copy /Y C:\dev\codebuilding\edk2\CryptoPkg\Library\OpensslLib\openssl\include\openssl\macros.h      openssl\macros.h
copy /Y C:\dev\codebuilding\edk2\CryptoPkg\Library\OpensslLib\openssl\include\openssl\opensslconf.h openssl\opensslconf.h

REM ---------------------------------------------------------------------------
REM Build Rust code targeting x86_64-unknown-uefi
REM ---------------------------------------------------------------------------
echo === Building Rust code ===
set PKG_CONFIG_PATH=C:\dev\lib\pkgconfig
set OPENSSL_LIB_DIR=C:\dev\lib
set OPENSSL_INCLUDE_DIR=C:\dev\include
set OPENSSL_STATIC=1
set PKG_CONFIG_ALLOW_CROSS=1
call "C:\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d C:\dev\codebuilding
cargo clean
cargo xtask build
if errorlevel 1 exit /b %errorlevel%
rustc -Vv
cargo -V
rustup show active-toolchain
rustup show
echo BUILD_DONE
exit /b 0
