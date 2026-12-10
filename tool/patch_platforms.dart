// Adds the Android permissions, minSdk and macOS entitlements LAN Share needs.
// Safe to run more than once. Run from the project root: dart run tool/patch_platforms.dart
import 'dart:io';

void main() {
  _manifest();
  _gradle();
  _mac();
  stdout.writeln('Platform patching finished.');
}

void _manifest() {
  final f = File('android/app/src/main/AndroidManifest.xml');
  if (!f.existsSync()) {
    stdout.writeln('Android: no android/ folder, skipped.');
    return;
  }
  var s = f.readAsStringSync();
  final add = StringBuffer();
  for (final p in const [
    'android.permission.INTERNET',
    'android.permission.ACCESS_WIFI_STATE',
    'android.permission.CHANGE_WIFI_MULTICAST_STATE',
    'android.permission.CAMERA',
  ]) {
    if (!s.contains('"$p"')) add.writeln('    <uses-permission android:name="$p"/>');
  }
  if (!s.contains('android.hardware.camera')) {
    add.writeln('    <uses-feature android:name="android.hardware.camera" android:required="false"/>');
  }
  if (add.isEmpty) {
    stdout.writeln('Android: manifest already patched.');
    return;
  }
  s = s.replaceFirstMapped(RegExp(r'<manifest[^>]*>'), (m) => '${m[0]}\n$add');
  f.writeAsStringSync(s);
  stdout.writeln('Android: permissions added.');
}

void _gradle() {
  for (final path in const ['android/app/build.gradle.kts', 'android/app/build.gradle']) {
    final f = File(path);
    if (!f.existsSync()) continue;
    final s = f.readAsStringSync();
    final n = s
        .replaceAll('minSdk = flutter.minSdkVersion', 'minSdk = 23')
        .replaceAll('minSdkVersion = flutter.minSdkVersion', 'minSdkVersion = 23')
        .replaceAll('minSdkVersion flutter.minSdkVersion', 'minSdkVersion 23');
    if (n != s) {
      f.writeAsStringSync(n);
      stdout.writeln('Android: minSdk set to 23 in $path.');
    }
  }
}

void _mac() {
  for (final name in const ['DebugProfile', 'Release']) {
    final f = File('macos/Runner/$name.entitlements');
    if (!f.existsSync()) continue;
    var s = f.readAsStringSync();
    final add = StringBuffer();
    for (final k in const [
      'com.apple.security.network.server',
      'com.apple.security.network.client',
      'com.apple.security.files.user-selected.read-only',
    ]) {
      if (!s.contains('<key>$k</key>')) add.writeln('\t<key>$k</key>\n\t<true/>');
    }
    if (!s.contains('keychain-access-groups')) {
      add.writeln('\t<key>keychain-access-groups</key>\n\t<array/>');
    }
    if (add.isEmpty) continue;
    final i = s.lastIndexOf('</dict>');
    s = s.substring(0, i) + add.toString() + s.substring(i);
    f.writeAsStringSync(s);
    stdout.writeln('macOS: entitlements added to $name.');
  }
}
