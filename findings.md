# Target platform level already survives the package link

## Root cause

The package route links the merged library manifest. A library manifest does not carry a target platform level. The platform then reads a missing level as the oldest level it knows and tells the user the app was built for an older version of the platform.

The tree manifest already declares minimum level 26 and target level 35. Both package routes read those two levels from the tree manifest and pass them to the resource linker (`--min-sdk-version` and `--target-sdk-version`). The link stops if the aligned package badging does not echo both levels. That repair is commit `70d72e4e049ce04c858f72ff72259c5772a20841`, already contained in `origin/main` at `288f3a8ae44704f20d87b4a9e9d68a210b55cbba`.

## Fix

No package change in this lane. Rebuilding would only repeat the linker flags and the badging check that are already on `origin/main`. Signing was left as it is.

## Platform level 35 review

Behavior that applies once the package targets level 35 was checked against the current phone sources:

- Edge-to-edge drawing is already the path at level 35. Content padding comes from system-bar and input-method insets. Status and navigation bar color calls are skipped at that level.
- Foreground services declare microphone, media playback, data sync, and special-use types. Pending results are immutable, or mutable only where the platform requires a changing result.
- Native libraries are linked with a 16 KiB maximum page size.
- The package does not start those services from a boot receiver and does not hold the overlay-window permission.
- A data-sync foreground service still has the platform's six-hour background limit. That limit is outside this defect and was not rebuilt.

Nothing in that review required a new package.

## Real-artifact proof

Connected handset `SM-F766U1`, platform release 17, platform level 37, dialog floor `ro.build.version.min_supported_target_sdk=28`. The installed lab package is `com.local.client.lab`, version code `2026121501`.

`dumpsys package` reports `minSdk=26 targetSdk=35`. The installed `base.apk` (14,059,590 bytes) badging reports `minSdkVersion:'26'` and `targetSdkVersion:'35'`, with `compileSdkVersion=35`. The binary manifest element `uses-sdk` has `minSdkVersion=26` and `targetSdkVersion=35`.

The older-version dialog is shown only when the package target is below 28. This package's target is 35, so that dialog does not apply. After a cold start of `com.local.client.lab/com.local.client.Activity`, the window list had the lab activity and no older-version dialog window, and the log had no deprecated-target warning. The handset lock screen was in front, so the activity was not visible to the eye; the platform reading of the installed package is the condition that shows or hides that dialog.
