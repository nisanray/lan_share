# LAN Share: setup

Serverless, mutually authenticated text and file sharing on a local network.
Android + Windows + macOS + Linux from one codebase. Other devices can join from any browser with no app.

Needs the Flutter SDK (3.22 or newer, Dart 3.3+). Check with `flutter doctor`.

## 1. Quick start (automatic)

macOS / Linux:

    chmod +x setup.sh && ./setup.sh

Windows: double-click `setup.bat` (or run it in a terminal).

The script generates the platform folders (android, windows, macos, linux), runs `flutter pub get`
and then `tool/patch_platforms.dart`, which adds everything listed in section 2. Safe to run twice.

Then:

    flutter run                      # choose a device
    flutter run -d windows           # or macos / linux / <android device id>

Release builds:

    flutter build apk --release      # Android (build/app/outputs/flutter-apk/app-release.apk)
    flutter build windows            # Windows
    flutter build macos              # macOS
    flutter build linux              # Linux

## 2. What gets configured (do this by hand if you skip the script)

### Android
`android/app/src/main/AndroidManifest.xml`, directly inside `<manifest ...>`:

    <uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.ACCESS_WIFI_STATE"/>
    <uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <uses-feature android:name="android.hardware.camera" android:required="false"/>

`android/app/build.gradle.kts` (or `build.gradle`): set the minimum SDK to 23

    minSdk = 23                 // Kotlin DSL
    minSdkVersion 23            // Groovy

Notes: the camera is only used to scan pairing QR codes. File picking uses the system picker, so no storage
permission is needed. Received files go to the app's own folder: Android/data/<app id>/files/LAN Share.
Use "Open" on a file to view or share it onward.

### macOS
`macos/Runner/DebugProfile.entitlements` and `macos/Runner/Release.entitlements`, inside the top `<dict>`:

    <key>com.apple.security.network.server</key><true/>
    <key>com.apple.security.network.client</key><true/>
    <key>com.apple.security.files.user-selected.read-only</key><true/>
    <key>keychain-access-groups</key><array/>

### Linux
    sudo apt install libsecret-1-dev libjsoncpp-dev zenity gnome-keyring

(`libsecret` + a running keyring store the device key, `zenity` powers the file picker.)

### Windows
No extra files. Windows Firewall will ask once: allow the app on **Private networks**. For browser access
also allow TCP port 8443.

## 3. Using it

Pair two devices (first time only)
- Phone + anything: Devices > "Pair with QR code" on one device, then Scan on the phone. No numbers to compare.
- Two computers: tap "Pair" next to the other device and confirm the same 6-digit code on both.
- After that they reconnect by themselves whenever both are on the network.

Share
- Type text and press send (Ctrl+Enter on desktop). Tap "+" to send files (up to 2 GB each).
- Everything is labelled with the device it came from. History is stored on the device, encrypted.

Browser access (no app on the other device)
1. Devices > Browser access > switch on (first time it creates a certificate; a few seconds).
2. Open the shown address (`https://<ip>:8443`) in any browser, or scan its QR with a phone camera.
3. The browser shows a 6-digit code. The owner taps Allow when it matches the code on the app.
4. The browser warns about the certificate once. Compare the SHA-256 fingerprint shown in the app, then continue.
Guests get a 12-hour session tied to their IP and can be removed any time from the same card.

## 4. Security design (short)
- Each device has an Ed25519 identity key kept in the OS secure storage.
- Connections use an ephemeral X25519 exchange (forward secrecy), signed transcripts, and AES-256-GCM on every frame
  with strictly increasing counters (replay-proof).
- Pairing is out-of-band: QR (pins the key + one-time token) or a 6-digit comparison, so a stranger on the Wi-Fi cannot
  slip in. A paired device that later shows a different key is blocked.
- Browser guests are approved per request, rate-limited, IP-bound and expire. Files are served only by id from the
  shared feed, always as downloads.

## 5. Troubleshooting
- Devices don't see each other: same Wi-Fi/subnet? Guest networks and some routers isolate clients (AP isolation) and block
  broadcast. A phone hotspot works. Turn VPNs off. Check the firewall prompt was allowed.
- Android receives nothing: keep the app open; Android pauses background networking.
- Browser won't connect: use `https://` and the exact port; accept the certificate warning once.
- Linux key storage errors: install libsecret and start a keyring (gnome-keyring or KWallet).
- macOS "keychain" errors in debug: make sure the entitlements above are present and the app is signed (Xcode > Signing).

## 6. Project layout
    lib/main.dart          app, crypto, networking, UI
    lib/web_assets.dart    the browser page (HTML/CSS/JS) served to guests
    pubspec.yaml           dependencies
    tool/patch_platforms.dart   Android/macOS configuration patcher
    setup.sh / setup.bat   one-shot setup
