@echo off
setlocal
if not defined RLLM_BUILD_UTC for /f %%T in ('powershell -NoProfile -Command "[DateTime]::UtcNow.ToString('yyyy-MM-dd__HH-mm-ssZ')"') do set "RLLM_BUILD_UTC=%%T"
set "project_dir=%~dp0"
if "%project_dir:~-1%"=="\" set "project_dir=%project_dir:~0,-1%"
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
call :check_toolchain
if errorlevel 1 exit /b 1
if /i "%~1"=="--check-toolchain" exit /b 0
rem Builds RLLM for Windows: the ARM64, x64 and x86 desktop executables, RLLM-Setup.exe
rem (installs the native build for the PC's processor), RLLM-Setup-x64.exe and the
rem x64 zip, plus static musl Linux desktop binaries for x86_64 and aarch64.
rem Every Windows executable is signed with the RLLM certificate when it is installed.
rem Each desktop executable embeds desktop.manifest, including longPathAware.
rem Default to the embedded in-repo REA core (rea_core\service.rs). Set REA_CORE to override.
if not defined REA_CORE (
  if exist "%project_dir%\rea_core\service.rs" (
    set "REA_CORE=%project_dir%\rea_core\service.rs"
  ) else (
    echo REA core was not found at %project_dir%\rea_core\service.rs. Sync rea_core or set REA_CORE to REA's core\service.rs.
    exit /b 1
  )
)
if not exist "%REA_CORE%" (
  echo REA core was not found at %REA_CORE%. Set REA_CORE to REA's core\service.rs.
  exit /b 1
)
rustup target add aarch64-pc-windows-msvc x86_64-pc-windows-msvc i686-pc-windows-msvc
if errorlevel 1 exit /b 1
if not "%RLLM_DESKTOP_OUT%"=="" (
  set "out=%RLLM_DESKTOP_OUT%"
) else (
  set "out=%project_dir%\output\desktop"
)
set "windows=%project_dir%\platform\windows"
set "vcvars=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat"
if not exist "%vcvars%" if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
  for /f "usebackq delims=" %%I in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    if exist "%%I\VC\Auxiliary\Build\vcvarsall.bat" set "vcvars=%%I\VC\Auxiliary\Build\vcvarsall.bat"
  )
)
if not exist "%vcvars%" (
  for %%E in (Enterprise Professional Community BuildTools) do (
    if exist "C:\Program Files\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvarsall.bat" (
      set "vcvars=C:\Program Files\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvarsall.bat"
    )
  )
)
if not exist "%vcvars%" (
  echo Could not locate Visual Studio vcvarsall.bat. Install Visual Studio Build Tools or Visual Studio 2022 C++ toolset. 1>&2
  exit /b 1
)
if /i "%PROCESSOR_ARCHITECTURE%"=="ARM64" (
  set "vc_arm64=arm64"
  set "vc_x64=arm64_amd64"
  set "vc_x86=arm64_x86"
) else (
  set "vc_arm64=amd64_arm64"
  set "vc_x64=amd64"
  set "vc_x86=amd64_x86"
)
set "rust=--edition 2021 --remap-path-prefix "%project_dir%=RLLM" -C opt-level=2 -C codegen-units=16 --target aarch64-pc-windows-msvc"
if not exist "%out%\x64" mkdir "%out%\x64"
if not exist "%out%\package" mkdir "%out%\package"
if not exist "%windows%\rllm.ico" (
  echo platform\windows\rllm.ico is missing. Write it with: RLLM-Desktop.exe --write-icon platform\windows\rllm.ico
  exit /b 1
)

call "%vcvars%" %vc_arm64% >nul
if errorlevel 1 exit /b 1
rc /nologo /fo "%out%\rllm.res" "%windows%\rllm.rc"
if errorlevel 1 exit /b 1
rc /nologo /d RLLM_SETUP /fo "%out%\setup.res" "%windows%\rllm.rc"
if errorlevel 1 exit /b 1
copy /y "%project_dir%\desktop.manifest" "%out%\app.manifest" >nul
if errorlevel 1 exit /b 1
pushd "%out%"
echo 1 24 "app.manifest">app.rc
rc /nologo /fo app.res app.rc
set "rc_err=%errorlevel%"
popd
if not "%rc_err%"=="0" exit /b 1
rustc %rust% --crate-name rea_native --crate-type rlib "%REA_CORE%" -o "%out%\librea_native.rlib"
if errorlevel 1 exit /b 1
rustc %rust% --crate-name client --crate-type bin --extern rea_native="%out%\librea_native.rlib" -C link-arg="%out%\rllm.res" -C link-arg="%out%\app.res" "%project_dir%\core\desktop.rs" -o "%out%\RLLM-Desktop.exe"
if errorlevel 1 exit /b 1
call :require_icon "%out%\RLLM-Desktop.exe" || exit /b 1
call :sign "%out%\RLLM-Desktop.exe" || exit /b 1
rem REA_CORE and RLLM_BUILD_UTC must cross this endlocal with the rest: every later target
rem compiles REA_CORE and embeds RLLM_BUILD_UTC for self-update eligibility.
endlocal & set "project_dir=%project_dir%" & set "out=%out%" & set "windows=%windows%" & set "vcvars=%vcvars%" & set "REA_CORE=%REA_CORE%" & set "RLLM_BUILD_UTC=%RLLM_BUILD_UTC%" & set "vc_arm64=%vc_arm64%" & set "vc_x64=%vc_x64%" & set "vc_x86=%vc_x86%" & set "RLLM_SKIP_LINUX=%RLLM_SKIP_LINUX%" & set "RLLM_REQUIRE_SIGNING=%RLLM_REQUIRE_SIGNING%"

setlocal
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
set "rust=--edition 2021 --remap-path-prefix "%project_dir%=RLLM" -C opt-level=2 -C codegen-units=16 --target x86_64-pc-windows-msvc"
call "%vcvars%" %vc_x64% >nul
if errorlevel 1 exit /b 1
rustc %rust% --crate-name rea_native --crate-type rlib "%REA_CORE%" -o "%out%\x64\librea_native.rlib"
if errorlevel 1 exit /b 1
rustc %rust% --crate-name client --crate-type bin --extern rea_native="%out%\x64\librea_native.rlib" -C link-arg="%out%\rllm.res" -C link-arg="%out%\app.res" "%project_dir%\core\desktop.rs" -o "%out%\x64\RLLM-Desktop.exe"
if errorlevel 1 exit /b 1
call :require_icon "%out%\x64\RLLM-Desktop.exe" || exit /b 1
call :sign "%out%\x64\RLLM-Desktop.exe" || exit /b 1
rem The setup is an x64 program so that it starts on both kinds of PC.
set "RLLM_ARM64=%out%\RLLM-Desktop.exe"
set "RLLM_X64=%out%\x64\RLLM-Desktop.exe"
rustc %rust% --crate-name setup --crate-type bin --cfg rllm_arm64 -C link-arg="%out%\setup.res" "%windows%\setup.rs" -o "%out%\RLLM-Setup.exe"
if errorlevel 1 exit /b 1
call :sign "%out%\RLLM-Setup.exe" || exit /b 1
rustc %rust% --crate-name setup --crate-type bin -C link-arg="%out%\setup.res" "%windows%\setup.rs" -o "%out%\x64\RLLM-Setup-x64.exe"
if errorlevel 1 exit /b 1
call :sign "%out%\x64\RLLM-Setup-x64.exe" || exit /b 1
endlocal & set "project_dir=%project_dir%" & set "out=%out%" & set "windows=%windows%" & set "vcvars=%vcvars%" & set "REA_CORE=%REA_CORE%" & set "RLLM_BUILD_UTC=%RLLM_BUILD_UTC%" & set "vc_arm64=%vc_arm64%" & set "vc_x64=%vc_x64%" & set "vc_x86=%vc_x86%" & set "RLLM_SKIP_LINUX=%RLLM_SKIP_LINUX%" & set "RLLM_REQUIRE_SIGNING=%RLLM_REQUIRE_SIGNING%"

call :build_x86
if errorlevel 1 exit /b 1

setlocal
rem The x64 zip carries the x64 setup, the public signing certificate and a short guide.
set "stage=%out%\package\RLLM-Windows-x64"
if exist "%stage%" rmdir /s /q "%stage%"
mkdir "%stage%"
copy /y "%out%\x64\RLLM-Setup-x64.exe" "%stage%\RLLM-Setup-x64.exe" >nul
copy /y "%windows%\README-x64.txt" "%stage%\Read me.txt" >nul
copy /y "%project_dir%\release\RLLM.cer" "%stage%\RLLM.cer" >nul
if exist "%out%\RLLM-Windows-x64.zip" del /q "%out%\RLLM-Windows-x64.zip"
tar -a -c -f "%out%\RLLM-Windows-x64.zip" -C "%out%\package" RLLM-Windows-x64
if errorlevel 1 exit /b 1
rem RLLM_SKIP_LINUX=1 leaves an already linked musl pair in place.
if /I "%RLLM_SKIP_LINUX%"=="1" (
  echo Skipping the Linux link. Existing linux\x86_64\RLLM-Desktop and linux\aarch64\RLLM-Desktop are unchanged.
) else (
  call :build_linux
  if errorlevel 1 exit /b 1
)
echo %out%\RLLM-Desktop.exe
echo %out%\x64\RLLM-Desktop.exe
echo %out%\x86\RLLM-Desktop.exe
echo %out%\RLLM-Setup.exe
echo %out%\x64\RLLM-Setup-x64.exe
echo %out%\RLLM-Windows-x64.zip
echo %out%\linux\x86_64\RLLM-Desktop
echo %out%\linux\aarch64\RLLM-Desktop
exit /b 0

:build_x86
setlocal
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
set "rust=--edition 2021 --remap-path-prefix "%project_dir%=RLLM" -C opt-level=2 -C codegen-units=16 --target i686-pc-windows-msvc"
call "%vcvars%" %vc_x86% >nul
if errorlevel 1 goto :x86_failed
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
if not exist "%out%\x86" mkdir "%out%\x86"
rem On 32-bit the pointer-sized window-long import is the long import.
rustc %rust% --crate-name rea_native --crate-type rlib "%REA_CORE%" -o "%out%\x86\librea_native.rlib"
if errorlevel 1 goto :x86_failed
rustc %rust% --crate-name client --crate-type bin --extern rea_native="%out%\x86\librea_native.rlib" -C link-arg="%out%\rllm.res" -C link-arg="%out%\app.res" -C link-arg=/ALTERNATENAME:__imp__SetWindowLongPtrW@12=__imp__SetWindowLongW@12 -C link-arg=/ALTERNATENAME:__imp__GetWindowLongPtrW@8=__imp__GetWindowLongW@8 "%project_dir%\core\desktop.rs" -o "%out%\x86\RLLM-Desktop.exe"
if errorlevel 1 goto :x86_failed
call :require_icon "%out%\x86\RLLM-Desktop.exe"
if errorlevel 1 goto :x86_failed
call :sign "%out%\x86\RLLM-Desktop.exe"
if errorlevel 1 goto :x86_failed
endlocal
exit /b 0
:x86_failed
endlocal
exit /b 1

:build_linux
setlocal
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
set "lld="
set "sysroot="
for /f "delims=" %%I in ('rustc --print sysroot') do set "sysroot=%%I"
for /f "delims=" %%I in ('dir /b /s "%sysroot%\lib\rustlib\rust-lld.exe"') do set "lld=%%I"
if not exist "%lld%" (
  echo rust-lld.exe was not found under the Rust sysroot. The Linux desktop target was not linked.
  endlocal
  exit /b 1
)
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
if errorlevel 1 (
  endlocal
  exit /b 1
)
call :linux_arch x86_64 x86_64-unknown-linux-musl
if errorlevel 1 (
  endlocal
  exit /b 1
)
call :linux_arch aarch64 aarch64-unknown-linux-musl
if errorlevel 1 (
  endlocal
  exit /b 1
)
endlocal
exit /b 0

:linux_arch
if not exist "%out%\linux\%~1" mkdir "%out%\linux\%~1"
rem Bundled musl has no renameat2. The object performs the syscall and sets errno.
rustc --edition 2021 --crate-name musl_renameat2 --crate-type lib --emit=obj -C opt-level=2 -C panic=abort -C debug-assertions=off --target %~2 "%windows%\musl_renameat2.rs" -o "%out%\linux\%~1\musl_renameat2.o"
if errorlevel 1 exit /b 1
rem Frida Core needs a dynamically linked libc on Linux (gum panics in static-libc hosts), so
rem the static musl desktop leaves it out; REA Frida tools there offload to a REA MCP server.
rustc --edition 2021 --crate-name rea_native --crate-type rlib --remap-path-prefix "%project_dir%=RLLM" -C opt-level=2 -C codegen-units=16 --target %~2 "%REA_CORE%" -o "%out%\linux\%~1\librea_native.rlib"
if errorlevel 1 exit /b 1
rustc --edition 2021 --crate-name client --crate-type bin --extern rea_native="%out%\linux\%~1\librea_native.rlib" --remap-path-prefix "%project_dir%=RLLM" -C opt-level=2 -C codegen-units=16 -C linker-flavor=ld.lld -C linker="%lld%" -C link-self-contained=yes -C link-arg="%out%\linux\%~1\musl_renameat2.o" --target %~2 "%project_dir%\core\desktop.rs" -o "%out%\linux\%~1\RLLM-Desktop"
if errorlevel 1 exit /b 1
echo %out%\linux\%~1\RLLM-Desktop
exit /b 0

:require_icon
powershell -NoProfile -ExecutionPolicy Bypass -File "%windows%\Check-Icon.ps1" -Path "%~1"
if errorlevel 1 exit /b 1
exit /b 0

:sign
set "SIGNTOOL=C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\arm64\signtool.exe"
if not exist "%SIGNTOOL%" (
  for /f "delims=" %%S in ('dir /b /s "C:\Program Files (x86)\Windows Kits\10\bin\signtool.exe" 2^>nul') do (
    echo %%S | findstr /i "\\x64\\" >nul && set "SIGNTOOL=%%S"
  )
)
if not exist "%SIGNTOOL%" set "SIGNTOOL=signtool.exe"
certutil -user -store My "RLLM" | findstr /C:"Subject:" | findstr /C:"RLLM" >nul
if errorlevel 1 (
  if /i "%RLLM_REQUIRE_SIGNING%"=="1" (
    echo The RLLM signing certificate is not installed and RLLM_REQUIRE_SIGNING=1 was requested. 1>&2
    exit /b 1
  )
  echo The RLLM signing certificate is not installed. %~nx1 was left unsigned.
  exit /b 0
)
"%SIGNTOOL%" sign /fd SHA256 /n "RLLM" /tr http://timestamp.digicert.com /td SHA256 /q "%~1"
exit /b %errorlevel%

:check_toolchain
set "toolchain_file=%project_dir%\docs\TOOLCHAIN.json"
if not exist "%toolchain_file%" (
  echo Toolchain pin file is missing: %toolchain_file% 1>&2
  exit /b 1
)
set "toolchain_version="
for /f "tokens=2 delims=:," %%V in ('findstr /C:"rustc_version" "%toolchain_file%"') do set "toolchain_version=%%~V"
set "toolchain_version=%toolchain_version: =%"
set "toolchain_version=%toolchain_version:"=%"
if not defined toolchain_version (
  echo Toolchain pin file has no rustc_version: %toolchain_file% 1>&2
  exit /b 1
)
set "active_version="
for /f "tokens=1,2" %%A in ('rustc --version 2^>nul') do if "%%A"=="rustc" set "active_version=%%B"
if not defined active_version (
  echo Could not read the active rustc version; docs/TOOLCHAIN.json requires rustc %toolchain_version%. 1>&2
  exit /b 1
)
if not "%active_version%"=="%toolchain_version%" (
  echo Rust toolchain mismatch: docs/TOOLCHAIN.json requires rustc %toolchain_version%; found rustc %active_version%. 1>&2
  exit /b 1
)
echo Pinned Rust toolchain OK: rustc %active_version%.
exit /b 0
