@echo off
rem Windows host route for the Android package. It performs the steps of
rem package.sh with the Windows builds of the same toolchain (tooling\windows,
rem tooling\platform) and signs only with the identity package.sh requires.
setlocal EnableDelayedExpansion
set "project_dir=%~dp0"
if "%project_dir:~-1%"=="\" set "project_dir=%project_dir:~0,-1%"
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
call :check_toolchain
if errorlevel 1 exit /b 1
if /i "%~1"=="--check-toolchain" exit /b 0
rem A private directory so concurrent runs do not share the input snapshot
rem or the release baseline. This is created while TEMP is still the process
rem temp; the per-build TEMP override happens only after the output directory exists.
call :make_pkg_tmp
if errorlevel 1 goto :failed
if not defined CLIENT_VARIANT set "CLIENT_VARIANT=lab"
if /i not "%CLIENT_VARIANT%"=="lab" if /i not "%CLIENT_VARIANT%"=="main" (
  echo Only the existing main or Lab application can be built.
  goto :refused
)
if not defined CLIENT_DEBUG set "CLIENT_DEBUG=0"
if /i not "%CLIENT_DEBUG%"=="0" if /i not "%CLIENT_DEBUG%"=="1" (
  echo CLIENT_DEBUG must be 0 or 1.
  goto :refused
)
if /i "%CLIENT_DEBUG%"=="1" if /i not "%CLIENT_VARIANT%"=="lab" (
  echo Debug packages are available only for the Lab variant.
  goto :refused
)
if not defined CLIENT_JDK set "CLIENT_JDK=%project_dir%\tooling\windows\jdk-17.0.21.1+2"
if not defined CLIENT_ANDROID set "CLIENT_ANDROID=%project_dir%\tooling\platform\android-35"
if not defined CLIENT_TOOLS set "CLIENT_TOOLS=%project_dir%\tooling\windows\android-15"
if not defined CLIENT_NDK set "CLIENT_NDK=%project_dir%\tooling\windows\android-ndk-r28c"
if not defined CLIENT_SIGNING_DIR set "CLIENT_SIGNING_DIR=%project_dir%\private"
set "PATH=%CLIENT_JDK%\bin;%PATH%"
set "JAVA_HOME=%CLIENT_JDK%"
rem Each run links its helper tools in its own temp directory. Two rustc
rem processes writing one output\windows-tools\alignment.exe race the linker
rem (LNK1104) and the loser deletes that exe, so the other run cannot use it.
set "tools=%PKG_TMP%\tools"

call :fingerprint "%PKG_TMP%\rllm-build-inputs-before.txt"
if not exist "%tools%" mkdir "%tools%"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" arm64 >nul
if errorlevel 1 goto :failed
for %%t in (alignment apk manifest) do (
  rustc --edition=2021 --crate-name %%t --remap-path-prefix "%project_dir%=RLLM" -C opt-level=2 -C codegen-units=1 "%project_dir%\tools\%%t.rs" -o "%tools%\%%t.exe"
  if errorlevel 1 goto :failed
)

set "base_package="
for /f "delims=" %%p in ('call "%tools%\manifest.exe" --package "%project_dir%\AndroidManifest.xml"') do set "base_package=%%p"
if not defined base_package (
  echo The package identity cannot be read from AndroidManifest.xml
  goto :refused
)
rem The SDK floors the built APK carries are read from the tree's own manifest
rem through the product tool, so the route that links the APK and the gate that
rem reads the built APK cannot hold two different floors. An APK that declares
rem no target SDK is read by the platform as the oldest level it knows.
set "min_sdk="
set "target_sdk="
for /f "tokens=1,2" %%a in ('call "%tools%\manifest.exe" --sdk "%project_dir%\AndroidManifest.xml"') do (
  set "min_sdk=%%a"
  set "target_sdk=%%b"
)
if not defined min_sdk (
  echo The SDK levels cannot be read from AndroidManifest.xml
  goto :refused
)
if not defined target_sdk (
  echo The SDK levels cannot be read from AndroidManifest.xml
  goto :refused
)
if /i "%CLIENT_VARIANT%"=="lab" (
  set "expected_certificate=ba3d016eb002221f6305378f9efe9b7dd9531a525bad8044cedd2cf63a3dbbd5"
) else (
  set "expected_certificate=0986a4fa6c571459d4df9a1a153b79e9e582776e11e30e3d29593768d5520643"
)
set "variant_package=%base_package%"
if /i "%CLIENT_VARIANT%"=="lab" set "variant_package=%base_package%.lab"

if not defined CLIENT_VERSION_CODE (
  echo Set CLIENT_VERSION_CODE to a version code from 1 through 2100000000.
  goto :refused
)
echo(%CLIENT_VERSION_CODE%| findstr /r /x "[1-9][0-9]*" >nul || (
  echo Version code must be 1..2100000000
  goto :refused
)
if %CLIENT_VERSION_CODE% GTR 2100000000 (
  echo Version code must be 1..2100000000
  goto :refused
)
set "baseline="
"%tools%\apk.exe" --release-baseline --root "%project_dir%" --package "%variant_package%" > "%PKG_TMP%\rllm-release-baseline.txt"
if errorlevel 1 (
  echo The release floor cannot be derived for package %variant_package%.
  goto :refused
)
set /p baseline=<"%PKG_TMP%\rllm-release-baseline.txt"
del /q "%PKG_TMP%\rllm-release-baseline.txt" >nul 2>&1
echo(%baseline%| findstr /r /x "[0-9][0-9]*" >nul || (
  echo The release floor cannot be derived for package %variant_package%.
  goto :refused
)
if %CLIENT_VERSION_CODE% LEQ %baseline% (
  echo Version code %CLIENT_VERSION_CODE% is not above the release floor %baseline% of package %variant_package%; a release must carry a higher code.
  goto :refused
)
rem Held until this run advances the floor. A higher code waits for it, so
rem the shared record is not asked to move downward while both are in flight.
if not exist "%project_dir%\output" mkdir "%project_dir%\output"
set "inflight_dir=%project_dir%\output\inflight-%variant_package%-%CLIENT_VERSION_CODE%"
if not exist "%inflight_dir%" mkdir "%inflight_dir%"
set "inflight=%inflight_dir%\run-%RANDOM%%RANDOM%"
>"%inflight%" echo inflight

if not defined RLLM_ANDROID_OUT set "RLLM_ANDROID_OUT=%project_dir%\output"
set "out=%RLLM_ANDROID_OUT%\android-%CLIENT_VARIANT%-%CLIENT_VERSION_CODE%"
if exist "%out%" (
  echo Output directory %out% already exists; a version code names one build.
  goto :refused
)
mkdir "%out%\classes" "%out%\dex" "%out%\stage\lib\arm64-v8a" "%out%\stage\lib\x86_64" "%out%\gen" "%out%\tmp"
set "TMP=%out%\tmp"
set "TEMP=%out%\tmp"

set "manifest=%out%\AndroidManifest.xml"
set "resource_package="
if /i "%CLIENT_VARIANT%"=="lab" set "resource_package=--custom-package %base_package%"
"%tools%\manifest.exe" --render %CLIENT_VARIANT% %CLIENT_VERSION_CODE% "%project_dir%\AndroidManifest.xml" "%manifest%" %CLIENT_DEBUG%
if errorlevel 1 goto :refused

rem Stage the pinned ML Kit AAR graph in an isolated build directory. The
rem custom packager still owns resource linking, dexing and APK assembly.
set "ANDROID_HOME=%out%\aicore-sdk"
set "ANDROID_SDK_ROOT=%ANDROID_HOME%"
set "GRADLE_USER_HOME=%out%\gradle-home"
mkdir "%ANDROID_HOME%\platforms" "%ANDROID_HOME%\build-tools"
mklink /J "%ANDROID_HOME%\platforms\android-35" "%CLIENT_ANDROID%" >nul
if errorlevel 1 goto :failed
mklink /J "%ANDROID_HOME%\build-tools\35.0.0" "%CLIENT_TOOLS%" >nul
if errorlevel 1 goto :failed
call "%project_dir%\platform\aicore-stage\gradlew.bat" -p "%project_dir%\platform\aicore-stage" --project-cache-dir "%out%\gradle-project-cache" --no-daemon -PrllmManifest="%manifest%" -PrllmStageDir="%out%\aicore-stage" -PrllmBuildDir="%out%\gradle-build" stageAicore
if errorlevel 1 goto :failed
set "manifest=%out%\aicore-stage\AndroidManifest.xml"

if /i not "%CLIENT_UNSIGNED%"=="1" (
  if not defined CLIENT_KEYSTORE set "CLIENT_KEYSTORE=%CLIENT_SIGNING_DIR%\rllm.p12"
  if not defined CLIENT_KEY_ALIAS set "CLIENT_KEY_ALIAS=rllm"
  if not defined CLIENT_KEY_PASSWORD if exist "%CLIENT_SIGNING_DIR%\rllm.password" set /p CLIENT_KEY_PASSWORD=<"%CLIENT_SIGNING_DIR%\rllm.password"
  if not defined CLIENT_KEY_PASSWORD (
    echo Set CLIENT_KEY_PASSWORD
    goto :refused
  )
  "%CLIENT_JDK%\bin\keytool.exe" -exportcert -keystore "!CLIENT_KEYSTORE!" -alias !CLIENT_KEY_ALIAS! -storepass:env CLIENT_KEY_PASSWORD -file "%out%\signing-certificate.der" >nul
  if errorlevel 1 goto :refused
  set "actual_certificate="
  for /f "skip=1 delims=" %%h in ('certutil -hashfile "%out%\signing-certificate.der" SHA256') do if not defined actual_certificate set "actual_certificate=%%h"
  set "actual_certificate=!actual_certificate: =!"
  if /i not "!actual_certificate!"=="%expected_certificate%" (
    echo Signing certificate differs from the required application identity. No APK was signed.
    goto :refused
  )
)

set "ndk_bin=%CLIENT_NDK%\toolchains\llvm\prebuilt\windows-x86_64\bin"
for %%i in ("aarch64-linux-android arm64-v8a aarch64-unknown-linux-musl" "x86_64-linux-android x86_64 x86_64-unknown-linux-musl") do (
  for /f "tokens=1,2,3" %%a in (%%i) do (
    if not defined REA_CORE (
      if exist "%project_dir%\rea_core\service.rs" (
        set "REA_CORE=%project_dir%\rea_core\service.rs"
      ) else (
        echo Set REA_CORE to the REA core service.rs. The Android package links the real REA core.
        goto :refused
      )
    )
    if not exist "!REA_CORE!" (
      echo REA_CORE does not name an existing file.
      goto :refused
    )
    rustc --edition=2021 --crate-name rea_native --crate-type rlib --remap-path-prefix "%project_dir%=RLLM" --target %%c -C opt-level=z -C codegen-units=1 -C panic=abort "!REA_CORE!" -o "%out%\librea-%%b.rlib"
    if errorlevel 1 goto :failed
    rustc --edition=2021 --crate-name rllm_rea_wrap --crate-type staticlib --remap-path-prefix "%project_dir%=RLLM" --target %%c -C opt-level=z -C panic=abort --extern rea_native="%out%\librea-%%b.rlib" "%project_dir%\core\rea_wrap_export.rs" -o "%out%\librea-wrap-%%b.a"
    if errorlevel 1 goto :failed
    call "%ndk_bin%\%%a35-clang.cmd" -shared -fPIC -O2 "%project_dir%\platform\jni\rea_musl_glue.c" "-Wl,--whole-archive" "%out%\librea-wrap-%%b.a" "-Wl,--no-whole-archive" "-Wl,--gc-sections" "-Wl,--version-script=%project_dir%\platform\jni\rea_wrap.map" "-Wl,--no-undefined" "-Wl,-soname,librea_wrap.so" "-Wl,-z,max-page-size=16384" -ldl -lm -llog -o "%out%\stage\lib\%%b\librea_wrap.so"
    if errorlevel 1 goto :failed
    "%ndk_bin%\llvm-strip.exe" --strip-unneeded "%out%\stage\lib\%%b\librea_wrap.so"
    if errorlevel 1 goto :failed
    rustc --edition=2021 --crate-name client --crate-type staticlib --remap-path-prefix "%project_dir%=RLLM" --target %%a -C opt-level=z -C codegen-units=1 -C panic=abort --cfg rllm_android_rea_wrap "%project_dir%\core\lib.rs" -o "%out%\lib-%%b.a"
    if errorlevel 1 goto :failed
    call "%ndk_bin%\%%a26-clang.cmd" -shared -fPIC -Oz "%project_dir%\platform\jni\bridge.c" "%out%\lib-%%b.a" "-L%out%\stage\lib\%%b" -lrea_wrap -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384 -Wl,-z,relro,-z,now -ldl -lm -llog -o "%out%\stage\lib\%%b\libclient.so"
    if errorlevel 1 goto :failed
    "%ndk_bin%\llvm-strip.exe" --strip-unneeded "%out%\stage\lib\%%b\libclient.so"
    if errorlevel 1 goto :failed
  )
)


"%CLIENT_TOOLS%\aapt2.exe" compile --dir "%project_dir%\res" -o "%out%\resources.zip"
if errorlevel 1 goto :failed
set resource_inputs="%out%\resources.zip"
for /d %%r in ("%out%\aicore-stage\res\*") do (
  set "resource_zip=%out%\resources-%%~nxr.zip"
  "%CLIENT_TOOLS%\aapt2.exe" compile --dir "%%~fr" -o "!resource_zip!"
  if errorlevel 1 goto :failed
  set resource_inputs=!resource_inputs! "!resource_zip!"
)
mkdir "%out%\pack-assets"
copy /y "%project_dir%\notices\monitor-MIT.txt" "%out%\pack-assets\" >nul
copy /y "%project_dir%\notices\rust-stdlib.txt" "%out%\pack-assets\" >nul
if exist "%out%\aicore-stage\assets" xcopy /e /i /y "%out%\aicore-stage\assets\*" "%out%\pack-assets\" >nul
set "debug_mode="
if /i "%CLIENT_DEBUG%"=="1" set "debug_mode=--debug-mode"
"%CLIENT_TOOLS%\aapt2.exe" link -o "%out%\resources.apk" -I "%CLIENT_ANDROID%\android.jar" --manifest "%manifest%" --min-sdk-version %min_sdk% --target-sdk-version %target_sdk% %debug_mode% %resource_package% -A "%out%\pack-assets" --java "%out%\gen" !resource_inputs!
if errorlevel 1 goto :failed
rem javac argument files treat a backslash as an escape, so the list uses forward slashes.
(for /f "delims=" %%f in ('dir /s /b /a-d "%project_dir%\platform\*.java" "%out%\gen\*.java"') do (
  set "source=%%f"
  echo(!source:\=/!
)) > "%out%\sources.txt"
"%CLIENT_JDK%\bin\javac.exe" --release 8 -encoding UTF-8 -cp "%CLIENT_ANDROID%\android.jar;%out%\aicore-stage\jars\*" -d "%out%\classes" @"%out%\sources.txt"
if errorlevel 1 goto :failed
"%CLIENT_JDK%\bin\jar.exe" cf "%out%\classes.jar" -C "%out%\classes" .
if errorlevel 1 goto :failed
set "d8_args=%out%\d8.args"
(
  echo(--lib
  echo(!CLIENT_ANDROID!\android.jar
  echo(--min-api
  echo(26
  echo(--output
  echo(!out!\dex
  echo(!out!\classes.jar
  for %%j in ("%out%\aicore-stage\jars\*.jar") do echo(%%~fj
) > "%d8_args%"
rem d8.bat parses %1 before forwarding to Java, so keep the response-file path unquoted here.
call "%CLIENT_TOOLS%\d8.bat" @%d8_args%
if errorlevel 1 goto :failed
copy /y "%out%\resources.apk" "%out%\package.apk" >nul
if exist "%out%\aicore-stage\lib" xcopy /e /i /y "%out%\aicore-stage\lib\*" "%out%\stage\lib\" >nul
set "dex_count=0"
for %%d in ("%out%\dex\classes*.dex") do if exist "%%~fd" set /a dex_count+=1
if !dex_count! EQU 0 (
  echo Missing D8 dex payload: classes.dex
  goto :failed
)
set "dex_entries=classes.dex"
for /l %%n in (1,1,!dex_count!) do (
  if %%n EQU 1 (set "dex_name=classes.dex") else set "dex_name=classes%%n.dex"
  if not exist "%out%\dex\!dex_name!" (
    echo Missing D8 dex payload: !dex_name!
    goto :failed
  )
  for %%s in ("%out%\dex\!dex_name!") do if %%~zs EQU 0 (
    echo Empty D8 dex payload: !dex_name!
    goto :failed
  )
  copy /y "%out%\dex\!dex_name!" "%out%\stage\!dex_name!" >nul
  if errorlevel 1 goto :failed
  if not exist "%out%\stage\!dex_name!" (
    echo Missing staged D8 dex payload: !dex_name!
    goto :failed
  )
  for %%s in ("%out%\stage\!dex_name!") do if %%~zs EQU 0 (
    echo Empty staged D8 dex payload: !dex_name!
    goto :failed
  )
  if %%n GTR 1 set "dex_entries=!dex_entries! !dex_name!"
)
for %%p in (lib\arm64-v8a\libclient.so lib\arm64-v8a\librea_wrap.so lib\x86_64\libclient.so lib\x86_64\librea_wrap.so) do (
  if not exist "%out%\stage\%%p" (
    echo Missing APK payload: %%p
    goto :failed
  )
  for %%s in ("%out%\stage\%%p") do if %%~zs EQU 0 (
    echo Missing APK payload: %%p
    goto :failed
  )
)
pushd "%out%\stage"
"%CLIENT_TOOLS%\aapt.exe" add "%out%\package.apk" !dex_entries! lib/arm64-v8a/libclient.so lib/arm64-v8a/librea_wrap.so lib/x86_64/libclient.so lib/x86_64/librea_wrap.so >nul
set "added=%errorlevel%"
popd
if not "%added%"=="0" goto :failed
"%tools%\alignment.exe" --tool "%CLIENT_TOOLS%\zipalign.exe" "%out%\package.apk" "%out%\aligned.apk"
if errorlevel 1 goto :failed
rem The built APK is read back before it is published: an APK that declares no
rem target SDK is read by the platform as the oldest level it knows, so the
rem build stops here rather than publishing an app the platform refuses.
"%CLIENT_TOOLS%\aapt2.exe" dump badging "%out%\aligned.apk" > "%out%\badging.txt"
if errorlevel 1 goto :failed
findstr /c:"targetSdkVersion:'%target_sdk%'" "%out%\badging.txt" >nul || (
  echo The built APK does not declare targetSdkVersion %target_sdk%.
  goto :refused
)
findstr /c:"minSdkVersion:'%min_sdk%'" "%out%\badging.txt" >nul || (
  echo The built APK does not declare minSdkVersion %min_sdk%.
  goto :refused
)

call :fingerprint "%out%\build-inputs.sha256"
fc "%out%\build-inputs.sha256" "%BEFORE%" >nul
if errorlevel 1 (
  echo Build inputs changed during compilation; restart from the current source before signing or delivering this APK.
  goto :refused
)

if /i "%CLIENT_UNSIGNED%"=="1" (
  copy /y "%out%\aligned.apk" "%out%\RLLM-unsigned.apk" >nul
  echo %out%\RLLM-unsigned.apk
  goto :succeeded
)
call "%CLIENT_TOOLS%\apksigner.bat" sign --ks "%CLIENT_KEYSTORE%" --ks-key-alias %CLIENT_KEY_ALIAS% --ks-pass env:CLIENT_KEY_PASSWORD --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false --out "%out%\signing.apk" "%out%\aligned.apk"
if errorlevel 1 goto :failed
call "%CLIENT_TOOLS%\apksigner.bat" verify --verbose "%out%\signing.apk" >nul
if errorlevel 1 goto :failed
copy /y /b "%out%\signing.apk" "%out%\RLLM.apk" >nul
fc /b "%out%\signing.apk" "%out%\RLLM.apk" >nul
if errorlevel 1 goto :failed
call "%CLIENT_TOOLS%\apksigner.bat" verify --verbose --print-certs "%out%\RLLM.apk" > "%out%\signature.txt"
if errorlevel 1 goto :failed
type "%out%\signature.txt"
findstr /x /c:"Signer #1 certificate SHA-256 digest: %expected_certificate%" "%out%\signature.txt" >nul || (
  echo Signed APK identity verification failed.
  goto :refused
)
"%CLIENT_TOOLS%\zipalign.exe" -c -P 16 4 "%out%\RLLM.apk"
if errorlevel 1 goto :failed
rem One advance at a time. Concurrent writers share one temp file and can
rem replace the publication record with a stale floor or fail the rename.
call :advance_baseline
if errorlevel 1 (
  echo The release floor of package %variant_package% could not be advanced to %CLIENT_VERSION_CODE%.
  goto :refused
)
echo %out%\RLLM.apk
goto :succeeded

:succeeded
call :cleanup_pkg_tmp
exit /b 0

rem A failure inside a parenthesized block or loop leaves through these labels,
rem because cmd can discard an exit code set from inside such a block.
:failed
call :cleanup_pkg_tmp
endlocal & exit /b 1

:refused
call :cleanup_pkg_tmp
endlocal & exit /b 2

:advance_baseline
set /a "baseline_wait=0"
:advance_wait_lower
set "lower_inflight="
for /d %%d in ("%project_dir%\output\inflight-%variant_package%-*") do call :note_lower_inflight "%%~d"
if not defined lower_inflight goto :advance_baseline_lock
set /a "baseline_wait+=1"
if !baseline_wait! GEQ 21600 exit /b 1
ping -n 2 127.0.0.1 >nul
goto :advance_wait_lower
:advance_baseline_lock
set "baseline_lock=%project_dir%\output\release-baseline.lockdir"
set /a "baseline_wait=0"
:advance_baseline_spin
mkdir "%baseline_lock%" 2>nul
if not errorlevel 1 goto :advance_baseline_held
set /a "baseline_wait+=1"
if !baseline_wait! GEQ 600 exit /b 1
ping -n 2 127.0.0.1 >nul
goto :advance_baseline_spin
:advance_baseline_held
"%tools%\apk.exe" --advance-baseline %CLIENT_VERSION_CODE% --root "%project_dir%" --package "%variant_package%"
set "adv_rc=!errorlevel!"
rd /s /q "%baseline_lock%" >nul 2>&1
exit /b !adv_rc!

:note_lower_inflight
set "got=%~nx1"
set "gotcode=!got:inflight-%variant_package%-=!"
if "!gotcode!"=="!got!" exit /b 0
echo(!gotcode!| findstr /r /x "[0-9][0-9]*" >nul || exit /b 0
if !gotcode! GEQ %CLIENT_VERSION_CODE% exit /b 0
if exist "%~1\*" set "lower_inflight=1"
exit /b 0

:cleanup_pkg_tmp
if defined inflight del /q "%inflight%" >nul 2>&1
if defined inflight_dir rd "%inflight_dir%" >nul 2>&1
if not defined PKG_TMP exit /b 0
rd /s /q "%PKG_TMP%" >nul 2>&1
exit /b 0

:make_pkg_tmp
set "PKG_TMP=%TEMP%\rllm-pkg-%RANDOM%%RANDOM%-%RANDOM%"
if exist "%PKG_TMP%" goto :make_pkg_tmp
mkdir "%PKG_TMP%" 2>nul
if not errorlevel 1 exit /b 0
if exist "%PKG_TMP%" goto :make_pkg_tmp
echo Could not create a private temp directory.
exit /b 1

:fingerprint
if not defined BEFORE set "BEFORE=%~1"
rem dir /s searches every named argument recursively, so single files are listed apart.
(
  for /f "delims=" %%f in ('dir /s /b /a-d /o:n "%project_dir%\core" "%project_dir%\platform" "%project_dir%\res" "%project_dir%\notices"') do call :digest "%%f"
  for %%f in ("%project_dir%\AndroidManifest.xml" "%project_dir%\package.sh" "%project_dir%\package.cmd" "%project_dir%\tools\alignment.rs" "%project_dir%\tools\manifest.rs") do call :digest "%%~f"
) > "%~1"
exit /b 0

:digest
set "digest="
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%~1" SHA256') do if not defined digest set "digest=%%h"
set "name=%~1"
echo(!digest: =!  !name:%project_dir%\=!
exit /b 0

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
