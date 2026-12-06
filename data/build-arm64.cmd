@echo off
rem Fast ARM64-only client rebuild for the LU-fix-reatool baseline/restore captures.
rem Mirrors desktop.cmd's ARM64 client stage exactly, reusing the already-built
rem librea_native.rlib, rllm.res and app.res under output\desktop. No icon check, no signing.
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" arm64 >nul
if errorlevel 1 exit /b 1
set "pd=C:\Users\Public\RLLM\loops-lanes\LU-fix-reatool-wt"
set "out=%pd%\output\desktop"
rustc --edition 2021 --remap-path-prefix "%pd%=RLLM" -C opt-level=2 -C codegen-units=16 --crate-name client --crate-type bin --extern rea_native="%out%\librea_native.rlib" -C link-arg="%out%\rllm.res" -C link-arg="%out%\app.res" "%pd%\core\desktop.rs" -o "%out%\RLLM-Desktop.exe"
exit /b %errorlevel%