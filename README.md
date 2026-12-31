# VIGILANT — Android Security

A native Android security inspection app built with Kotlin and Jetpack Compose.

## Current version — 0.9.0

- Dark security dashboard with scan status and result counters.
- Local inventory of launcher-visible applications.
- Weighted permission-risk scoring for user-installed apps, including additional points for risky permission combinations.
- The score is an explainable heuristic signal, not a malware probability or verdict.
- System and updated system apps are classified separately and are not warned solely for requesting platform permissions.
- Permission indicators are review signals, not malware verdicts.
- SHA-256 calculation for accessible installed APK files.
- User-selected APK inspection through Android's document picker.
- APK manifest metadata, requested permissions, and streaming SHA-256 calculation.
- APK report includes min/target Android API, debuggable flag, backup flag, and signing-certificate SHA-256 fingerprint.
- Temporary APK copies are deleted after inspection; no broad storage permission is requested.
- Offline URL inspection with HTTP, user-info, Punycode, IP-host, unusual-port, redirect-parameter, and short-link indicators.
- SHA-256 reputation lookup for APK files through the MalwareBazaar community API.
- The reputation request sends only the SHA-256 hash and API key; it never uploads the APK file.
- The MalwareBazaar API key is held in screen memory only and is not saved in app preferences.
- URL checks run locally; links are never opened or sent to a server by the checker.
- Persistent local scan history (last 50 scans).
- Animated interface, custom launcher icon, and Android security settings shortcut.
- GitHub Actions workflow for debug APK compilation and downloadable artifacts.

## Build

Requirements: JDK 17, Android SDK 36, Gradle 8.13.

```bash
gradle assembleDebug
```

APK output: `app/build/outputs/apk/debug/app-debug.apk`.

## Important security limitations

VIGILANT 0.9.0 combines local inspection with an explicit online hash reputation lookup, not a certified antivirus or real-time malware protection service. Permission-based heuristics can produce false positives and cannot prove that an app is malicious or safe. Android package visibility also limits which applications VIGILANT can inspect. This build intentionally inspects launcher-visible apps and does not request broad package visibility.

APK metadata and certificate fingerprints help identify files and compare builds, but do not establish that a file is trustworthy. Installed-app analysis and URL heuristics run locally. The URL checker does not query DNS, inspect certificates, or fetch web pages. The optional MalwareBazaar hash lookup is online and sends the selected SHA-256 hash plus the user's API key to MalwareBazaar; the APK itself is never uploaded. The community API requires an Auth-Key and is subject to its fair-use rules. A hash not found in the database is not proof that a file is safe.

Keep Google Play Protect enabled.

## Roadmap

1. Signed, locally cached threat-intelligence feed with freshness checks.
2. Safer background scheduled checks with clear user controls.
3. More APK structure/signature validation and release signing.

## Tech stack

- Kotlin
- Jetpack Compose / Material 3
- AndroidX
- Kotlin Coroutines
- GitHub Actions

## License

MIT
