#!/usr/bin/env bash
# One-shot setup for macOS / Linux. Needs the Flutter SDK on PATH.
set -e
cd "$(dirname "$0")"
flutter create . --project-name lan_share --org com.lanshare --platforms=android,windows,macos,linux
flutter pub get
dart run tool/patch_platforms.dart
echo
echo "Ready. Run:  flutter run            (pick a device)"
echo "Release:     flutter build apk --release   |   flutter build macos   |   flutter build linux"
