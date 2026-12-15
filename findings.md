# Update check lock

## What the installed phone did first

The hang sentence was not on the device. Cold start of the installed lab package `com.local.client.lab` (version code 2026121501, version name 0.1-lab.2026121501, lastUpdateTime 2026-12-14 22:28:47, minSdk 26, targetSdk 35) finished the check:

```text
12-14 23:42:35.978 23180 23296 I RLLM    : Update opening check enabled=true
12-14 23:42:35.979 23180 23296 I RLLM    : Update lock acquired
12-14 23:42:35.980 23180 23296 I RLLM    : Update lock acquired
12-14 23:42:35.980 23180 23296 I RLLM    : Update lock acquired
12-14 23:42:39.351 23180 23296 I RLLM    : Update status: Up to date
```

That build logs the acquire and does not log a release. The check still reached "Up to date". No log line was "Another update check is in progress".

## Root cause

`Cache::lock` turned every `try_lock` failure into the one sentence "Another update check is in progress". A permission error, a missing lock primitive, and a real conflict all looked like a stuck check, and the underlying error was discarded.

The same exclusive lock was held across the release feed and the asset download. A slow or stalled read kept the lock until the read finished or timed out. The 2026121501 process held it for the whole download (23:54:00.016 acquire, 23:54:30.379 status). A second check in that window failed the lock and could only report the collapsed sentence.

Closing the guard does not unlock a duplicated descriptor, so a leaked fd in the same process keeps the lock after the guard is gone. The desktop background check returned without writing a status when the lock failed, which left the placeholder "Checking for updates…". The Unix launcher blocked on `File::lock` for the whole download.

## Surfaced error

The phone runs did not hit a lock failure, so there is no device line that is only the old sentence. The installed 2026121502 build logs the path on acquire and release. A real conflict now reads `Another update check is in progress: file lock would block (<path>)`. Any other lock error reads `Update lock failed at <path>: <detail>` and includes the OS error. An unsupported flock is logged and the check continues.

Device buffer after that build was installed (`adb logcat -d -s RLLM:I`):

```text
12-15 00:00:20.044   696   842 I RLLM    : Update opening check enabled=true
12-15 00:00:20.046   696   842 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:20.047   696   842 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:20.047   696   842 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:20.047   696   842 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:20.048   696   842 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:20.048   696   842 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:23.226   696   842 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:23.234   696   842 I RLLM    : Update status: Up to date
12-15 00:00:23.234   696   842 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:00:23.234   696   842 I RLLM    : Update status: Up to date
```

The gap from 00:00:20.048 to 00:00:23.226 is the feed read with the lock released. "Up to date" is the check result after 2026121502 was already installed. It is not the self-update.

## Fix

The lock is paused for the feed and for the asset write into a unique partial (`download.<pid>.<nanos>.<tick>.part`), then taken again for the hash, rename, and record. Same-process leaked descriptors are unlocked with `LOCK_UN` only when this process has no live guard. Other processes are not stolen. Desktop and launcher lock failures are written out instead of dropped or blocked across the download. Signing was not changed. Package signer SHA-256 is `ba3d016eb002221f6305378f9efe9b7dd9531a525bad8044cedd2cf63a3dbbd5`.

## Phone self-update

`REQUEST_INSTALL_PACKAGES` for `com.local.client.lab` was set to allow so the app's own installer session could be committed. The update was not installed with `adb install`.

First opening of 2026121501 after the lab release existed downloaded it:

```text
12-14 23:54:00.015 25480 25528 I RLLM    : Update opening check enabled=true
12-14 23:54:00.016 25480 25528 I RLLM    : Update lock acquired
12-14 23:54:00.016 25480 25528 I RLLM    : Update lock acquired
12-14 23:54:00.017 25480 25528 I RLLM    : Update lock acquired
12-14 23:54:30.379 25480 25528 I RLLM    : Update status: Update ready for next opening
```

Next opening submitted the app's installer:

```text
12-14 23:54:33.428 26108 26153 I RLLM    : Update opening check enabled=true
12-14 23:54:33.428 26108 26153 I RLLM    : Update lock acquired
12-14 23:54:33.429 26108 26153 I RLLM    : Update lock acquired
12-14 23:54:33.515  1854  2520 I PackageInstaller: getting through the check
12-14 23:54:33.515  1854  2520 I PackageInstaller: UserManager.DISALLOW_NON_MARKET_APP_BY_KNOX : false
12-14 23:54:33.558  1854  3348 I PackageInstallerSession: START COMMIT SESSION: id{1721845152}
12-14 23:54:33.559 26108 26153 I RLLM    : Update lock acquired
```

Play Protect held session 1721845152 until Scan app reported the package safe and Install was tapped. The session then completed:

```text
12-14 23:59:48.597  1854  2106 D PackageInstallerSession: Marking session 1721845152 as applied
12-14 23:59:48.599  1854  2296 I PackageInstallerSession: result of session: 1{1721845152}, Session installed
versionCode=2026121502 minSdk=26 targetSdk=35
versionName=0.1-lab.2026121502
lastUpdateTime=2026-12-14 23:59:48
```

The release used by that update is tag `RLLM__Android-Lab__2026-12-15__04-53-08Z`, asset `RLLM-Lab-2026121502.apk`, 14121030 bytes, digest `sha256:c3cb758f6ee5b49b6a05ef3e941a5a6b55376742c31d08f59a14b3e0d7211126`.

## Installer self-update

Host is Windows on ARM64. The desktop binary was compiled with floor `2026-12-01__00-00-00Z` so the published Windows stamp `2026-12-13__17-39-57Z` is newer. Data directory was a temporary `LOCALAPPDATA`. The user's Downloads entries were unchanged (`RLLM-full-2026-11-18T05-46-12Z.zip` and `RLLM-Lab-2026121303.apk` before and after).

Stdio `{"action":"toggle_auto_updates","inputs":null}` on pid 25236:

```text
2026-12-15T00:08:11 STATUS alive=True text=Checking for updates… files=download.25236.1797311288274161300.0.part=125501656,status=23,update.lock=0
2026-12-15T00:08:15 STATUS alive=True text=Update ready for next opening files=2a026c9ccc8236e809d8bde0de3e57d37421e31a509abdff2e7b267a08585533-RLLM-Setup.exe=125501656,ready.json=171,status=29,update.lock=0
```

`ready.json`:

```json
{"digest":"2a026c9ccc8236e809d8bde0de3e57d37421e31a509abdff2e7b267a08585533","name":"RLLM-Setup.exe","size":125501656,"tag":"RLLM__Windows-Desktop__2026-12-13__17-39-57Z"}
```

SHA-256 of the staged file is `2a026c9ccc8236e809d8bde0de3e57d37421e31a509abdff2e7b267a08585533`, the same as the published asset.

The next opening (pid 30904) started that file. The setup process was pid 30520, path ending in `release-updates\2a026c9ccc8236e809d8bde0de3e57d37421e31a509abdff2e7b267a08585533-RLLM-Setup.exe`. Its window was class `#32770`, title `RLLM Setup`. The confirm dialog was closed without installing, so this PC's installed copy was not replaced. The desktop process exited 0. `offered` is the same digest. The Unix launcher was changed to `try_lock` and to drop the lock during download; this host cannot run that Unix program.

## Retest after rebase

The updater sources are unchanged from the build that is installed. After rebase onto current `origin/main`, a fresh cold start of the installed package still finishes the check. versionCode stays 2026121502, lastUpdateTime 2026-12-14 23:59:48.

```text
12-15 00:14:20.392  5897  5947 I RLLM    : Update opening check enabled=true
12-15 00:14:20.392  5897  5947 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:20.393  5897  5947 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:20.393  5897  5947 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:20.393  5897  5947 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:20.393  5897  5947 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:20.393  5897  5947 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:23.518  5897  5947 I RLLM    : Update lock acquired /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:23.526  5897  5947 I RLLM    : Update status: Up to date
12-15 00:14:23.526  5897  5947 I RLLM    : Update lock released /data/user/0/com.local.client.lab/no_backup/release-updates/update.lock
12-15 00:14:23.526  5897  5947 I RLLM    : Update status: Up to date
```
