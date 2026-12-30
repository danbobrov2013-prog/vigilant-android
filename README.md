# VIGILANT — Android Security

A native Android security app built with Kotlin and Jetpack Compose.

## Current stage — 0.5.0

- New custom VIGILANT shield launcher icon.
- Animated transitions between primary screens.
- Animated scan progress, shield pulse feedback, and expandable card motion.
- Refined dark interface with a brighter mint security accent.
- Optional automatic local app scan when VIGILANT is opened.
- Security settings shortcut to Android's built-in security settings.
- Clear separation between VIGILANT's local inspection and Android's system protection.

- Dark security dashboard with scan status and result counters.
- Local inventory of launcher-visible applications.
- Heuristic review of selected high-impact permissions for user-installed apps.\n- Android system and updated system apps are classified separately and are not warned solely for requesting platform permissions.\n- Permission indicators are explicitly presented as review signals, not malware verdicts.
- SHA-256 calculation for accessible installed APK files.
- Apps, activity log, and settings screens.
- Persistent local scan history (last 50 scans).
- User-selected APK inspection through Android's document picker.
- APK manifest metadata, requested permissions, and streaming SHA-256 calculation.
- Temporary APK copies are deleted after inspection; no broad storage permission is requested.
- Tap an app to open a detailed report with permission indicators and SHA-256.
- GitHub Actions workflow for debug APK compilation and downloadable APK artifacts.

## Build

Requirements: JDK 17, Android SDK 36, Gradle 8.13.

```bash
gradle assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Important security limitations

VIGILANT 0.5.0 is an early local inspection tool, not a certified antivirus and not a real-time malware protection service. Permission-based heuristics can produce false positives and cannot prove that an app is malicious or safe. Android package visibility also limits which applications an app can inspect. This build intentionally inspects launcher-visible apps and does not request broad package visibility.

The scanner currently performs local analysis only. It does not upload app names, APK files, hashes, or scan results to a server.

## Roadmap

1. Signed threat intelligence feed and hash reputation checks.
2. Safe link reputation checks.
3. Safer background scheduled checks with clear user controls.
4. Automated tests and release signing.

## Tech stack

- Kotlin
- Jetpack Compose / Material 3
- AndroidX
- Kotlin Coroutines
- GitHub Actions

## License

MIT
