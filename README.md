# VIGILANT — Android Security

A native Android security inspection app built with Kotlin and Jetpack Compose.

## Current version — 0.12.0

- Dark security dashboard with scan status and result counters.
- Local inventory of all installed packages using Android's broad package-visibility permission.
- Risk-focused app list with a switch between warnings and all installed apps.
- Weighted permission-risk scoring with service declarations and risky permission combinations; ordinary single permissions no longer trigger warnings by themselves.
- Android system uninstall flow for flagged user-installed apps; the user must confirm removal in Android.
- The score is an explainable heuristic signal, not a malware probability or verdict.
- System and updated system apps are classified separately and are not warned solely for requesting platform permissions.
- Permission indicators are review signals, not malware verdicts.
- SHA-256 calculation for accessible installed APK files.
- User-selected APK inspection through Android's document picker.
- APK manifest metadata, requested permissions, and streaming SHA-256 calculation.
- APK report includes min/target Android API, debuggable flag, backup flag, and signing-certificate SHA-256 fingerprint.
- APK signatures are cryptographically verified with Google's apksig library; the report lists verified schemes, signer fingerprints, and validation errors.
- APK manifest inspection lists exported activities, services, receivers, and providers, including declared component-level permission protection. Exported components are review signals, not automatic vulnerability findings.
- Temporary APK copies are deleted after inspection; no broad storage permission is requested.
- Offline URL inspection with HTTP, user-info, Punycode, IP-host, unusual-port, redirect-parameter, and short-link indicators.
- SHA-256 reputation lookup for APK files through the MalwareBazaar community API.
- The reputation request sends only the SHA-256 hash and API key; it never uploads the APK file.
- The MalwareBazaar API key is held in screen memory only and is not saved in app preferences.
- URL checks run locally; links are never opened or sent to a server by the checker.
- Optional WorkManager background scan about once every 24 hours, disabled by default and constrained to run when battery is not low.
- ECDSA-signed threat-feed verifier with detached signatures, expiry checks, bounded feed size, and verified local caching.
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

VIGILANT 0.12.0 combines local inspection with explicit online hash reputation lookup and optional scheduled scans, not a certified antivirus or real-time malware protection service. Permission-based heuristics can produce false positives and cannot prove that an app is malicious or safe. The app declares `QUERY_ALL_PACKAGES` because a full installed-package inventory is core functionality of this security utility. Google Play restricts this permission to approved core use cases; direct APK distribution does not itself imply Play approval. Android and device-management restrictions may still limit package details.

APK signature verification proves that the package contents match the signer certificate; it does not prove that the signer is reputable or that the application is harmless. APK metadata and certificate fingerprints help identify files and compare builds, but do not establish that a file is trustworthy. Installed-app analysis and URL heuristics run locally. The URL checker does not query DNS, inspect certificates, or fetch web pages. The optional MalwareBazaar hash lookup is online and sends the selected SHA-256 hash plus the user's API key to MalwareBazaar; the APK itself is never uploaded. The community API requires an Auth-Key and is subject to its fair-use rules. A hash not found in the database is not proof that a file is safe.

### Signed threat-feed setup

The repository includes an empty source list at `security/threat-feed.entries.json`, an ECDSA P-256 key-generation helper, a feed-signing script, and the in-app signature/expiry verifier.

1. Generate a key pair with `bash scripts/generate-threat-feed-key.sh`.
2. Put the contents of `threat-feed-public.der.b64` in your local Gradle property named `VIGILANT_FEED_PUBLIC_KEY_BASE64`.
3. Add curated SHA-256 entries to `security/threat-feed.entries.json`.
4. Sign the feed with `bash scripts/sign-threat-feed.sh /path/to/threat-feed-private.pem`.
5. Commit only `security/threat-feed.json` and `security/threat-feed.sig`. Never commit the private key.

Until a public key is configured in the build and a signed feed has been published, the in-app signed-feed lookup intentionally stays unavailable. An absent or invalid signature is never treated as a clean result.

Keep Google Play Protect enabled.

## Roadmap

1. Connect signed-feed publishing to protected CI secrets and add feed administration controls.
2. Release signing with a separately protected upload key.
3. Deeper APK static analysis and regression coverage.

## Tech stack

- Kotlin
- Jetpack Compose / Material 3
- AndroidX
- Kotlin Coroutines
- GitHub Actions

## License

MIT
