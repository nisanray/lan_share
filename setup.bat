@echo off
rem One-shot setup for Windows. Needs the Flutter SDK on PATH.
cd /d "%~dp0"
call flutter create . --project-name lan_share --org com.lanshare --platforms=android,windows,macos,linux
if errorlevel 1 exit /b 1
call flutter pub get
call dart run tool\patch_platforms.dart
echo.
echo Ready. Run:  flutter run -d windows
echo Release:     flutter build windows   ^|   flutter build apk --release
