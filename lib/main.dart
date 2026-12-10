// LAN Share 2 — serverless, mutually authenticated text + file sharing on a local network.
//
// Discovery : UDP broadcast beacons (port 45454). No server, no internet.
// Transport : direct WebSocket between devices.
// Security  : Ed25519 device identity, ephemeral X25519 (forward secrecy), signed transcript,
//             AES-256-GCM on every frame, strict counters (anti-replay).
// Pairing   : QR code (out-of-band key pinning + one-time token) OR 6-digit code comparison.
// Files     : chunked binary frames over the same encrypted link, with flow control.
// Browser   : optional HTTPS page (self-signed cert) so guests can join with no app; every guest
//             is approved on-device with a matching code and gets an IP-bound, expiring session.
// History   : stored on-device, encrypted with a key derived from the device identity.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:basic_utils/basic_utils.dart' as bu show CryptoUtils, X509Utils;
import 'package:cryptography/cryptography.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:mobile_scanner/mobile_scanner.dart';
import 'package:cross_file/cross_file.dart';
import 'package:open_filex/open_filex.dart';
import 'package:path_provider/path_provider.dart';
import 'package:permission_handler/permission_handler.dart';
import 'package:qr_flutter/qr_flutter.dart';
import 'package:screenshot/screenshot.dart';
import 'package:share_plus/share_plus.dart';

import 'web_assets.dart';

// ═════════════════════════ helpers ═════════════════════════
final _ed = Ed25519();
final _x = X25519();
final _aes = AesGcm.with256bits();
final _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 32);

String b64(List<int> b) => base64Encode(b);
Uint8List unb64(String s) => base64Decode(s);
String hex(List<int> b) => b.map((e) => e.toRadixString(16).padLeft(2, '0')).join();
Uint8List unhex(String s) {
  final o = Uint8List(s.length ~/ 2);
  for (var i = 0; i < o.length; i++) {
    o[i] = int.parse(s.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return o;
}

Future<List<int>> sha(List<int> d) async => (await Sha256().hash(d)).bytes;
Future<String> idOf(List<int> pub) async => hex((await sha(pub)).sublist(0, 8));
String rid() => hex(List.generate(8, (_) => Random.secure().nextInt(256)));
Uint8List _u64(int v) => (ByteData(8)..setUint64(0, v)).buffer.asUint8List();
Uint8List _nonce(int dir, int ctr) {
  final b = ByteData(12)
    ..setUint8(0, dir)
    ..setUint64(4, ctr);
  return b.buffer.asUint8List();
}

bool ctEq(String a, String b) {
  if (a.length != b.length) return false;
  var r = 0;
  for (var i = 0; i < a.length; i++) {
    r |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return r == 0;
}

String fmtSize(int b) {
  if (b < 1024) return '$b B';
  if (b < 1048576) return '${(b / 1024).toStringAsFixed(1)} KB';
  if (b < 1073741824) return '${(b / 1048576).toStringAsFixed(1)} MB';
  return '${(b / 1073741824).toStringAsFixed(2)} GB';
}

String cleanName(String n) {
  n = n.split(RegExp(r'[\\/]')).last;
  n = n.replaceAll(RegExp(r'[\x00-\x1f<>:"|?*]'), '_').trim();
  while (n.startsWith('.')) {
    n = n.substring(1);
  }
  if (n.length > 120) n = n.substring(n.length - 120);
  return n.isEmpty ? 'file' : n;
}

Future<List<String>> localIps() async {
  try {
    final l = await NetworkInterface.list(type: InternetAddressType.IPv4);
    return l.expand((i) => i.addresses).where((a) => !a.isLoopback).map((a) => a.address).take(4).toList();
  } catch (_) {
    return [];
  }
}

// ═════════════════════════ models ═════════════════════════
class Identity {
  Identity(this.kp, this.pub, this.id, this.hist);
  final SimpleKeyPair kp;
  final List<int> pub;
  final String id;
  final SecretKey hist;

  static Future<Identity> load(FlutterSecureStorage st) async {
    final s = await st.read(key: 'seed');
    List<int> seed;
    if (s == null) {
      seed = List.generate(32, (_) => Random.secure().nextInt(256));
      await st.write(key: 'seed', value: b64(seed));
    } else {
      seed = unb64(s);
    }
    final kp = await _ed.newKeyPairFromSeed(seed);
    final pub = (await kp.extractPublicKey()).bytes;
    final hist = await _hkdf.deriveKey(
        secretKey: SecretKey(seed), nonce: const <int>[], info: utf8.encode('lanshare/history'));
    return Identity(kp, pub, await idOf(pub), hist);
  }
}

class Trusted {
  Trusted(this.ed, this.name);
  final String ed;
  String name;
}

class Peer {
  Peer(this.id, this.name, this.ip, this.port, this.seen);
  final String id;
  String name, ip;
  int port;
  DateTime seen;
}

class Msg {
  Msg(this.id, this.fromId, this.fromName, this.text, this.ts, this.mine,
      {this.kind = 'text', this.fileName, this.size = 0, this.path, this.origin});
  final String id, fromId, fromName, text, kind;
  final int ts, size;
  final bool mine;
  final String? fileName, path, origin;
  final progress = ValueNotifier<double>(0);
  final status = ValueNotifier<String>('done'); // sending | receiving | done | failed | missing

  Map<String, dynamic> toJson() => {
        'id': id, 'f': fromId, 'fn': fromName, 't': text, 'ts': ts, 'm': mine,
        'k': kind, 'n': fileName, 's': size, 'p': path,
      };

  factory Msg.fromJson(Map<String, dynamic> j) {
    final m = Msg(j['id'], j['f'], j['fn'], j['t'], j['ts'], j['m'],
        kind: j['k'], fileName: j['n'], size: j['s'] ?? 0, path: j['p']);
    if (m.kind == 'file') {
      m.progress.value = 1;
      m.status.value = (m.path != null && File(m.path!).existsSync()) ? 'done' : 'missing';
    }
    return m;
  }
}

class _Out {
  int acked = 0;
  bool cancelled = false;
  Completer<void>? wait;
  void poke() {
    if (!(wait?.isCompleted ?? true)) wait!.complete();
  }
}

class _In {
  _In(this.msg, this.raf, this.path, this.size);
  final Msg msg;
  final RandomAccessFile raf;
  final String path;
  final int size;
  int received = 0, lastAck = 0;
}

// ═════════════════════════ secure link ═════════════════════════
class Link {
  Link(this.node, this.ws, this.initiator);
  final Node node;
  final WebSocket ws;
  final bool initiator;

  SimpleKeyPair? myX;
  List<int> myXPub = [], peerEd = [], peerX = [], transcript = [];
  SecretKey? sendKey, recvKey;
  int sendCtr = 0, recvCtr = -1;
  String? peerId;
  String peerName = '…';
  String sas = '';
  bool authed = false, localOk = false, remoteOk = false, ready = false, closed = false;
  Future<dynamic> _sq = Future.value(), _rq = Future.value();
  Timer? _hs;
  final outs = <String, _Out>{};
  final ins = <String, _In>{};

  void run() {
    node._all.add(this);
    _hs = Timer(const Duration(seconds: 10), () {
      if (!authed) close();
    });
    ws.listen((d) {
      if (d is String) {
        if (d.length > 300000) return close();
        _rq = _rq.then((_) => _frame(d)).catchError((_) => close());
      } else if (d is List<int>) {
        if (d.length > 200000) return close();
        final u = d is Uint8List ? d : Uint8List.fromList(d);
        _rq = _rq.then((_) => _onBin(u)).catchError((_) => close());
      } else {
        close();
      }
    }, onDone: close, onError: (_) => close());
  }

  Future<void> begin() async {
    myX = await _x.newKeyPair();
    myXPub = (await myX!.extractPublicKey()).bytes;
    ws.add(jsonEncode({'t': 'hi', 'ed': b64(node.id.pub), 'x': b64(myXPub)}));
  }

  Future<void> _frame(String d) async {
    final m = jsonDecode(d) as Map<String, dynamic>;
    switch (m['t']) {
      case 'hi':
        return _onHi(m);
      case 'auth':
        return _onAuth(m);
      case 'e':
        return _onEnc(m);
      default:
        close();
    }
  }

  Future<bool> _verify(String role, String sig) => _ed.verify(
        [...utf8.encode(role), ...transcript],
        signature: Signature(unb64(sig), publicKey: SimplePublicKey(peerEd, type: KeyPairType.ed25519)),
      );

  Future<void> _onHi(Map<String, dynamic> m) async {
    if (peerEd.isNotEmpty || (initiator && myX == null)) return close();
    peerEd = unb64(m['ed']);
    peerX = unb64(m['x']);
    if (peerEd.length != 32 || peerX.length != 32) return close();
    if (!initiator) {
      myX = await _x.newKeyPair();
      myXPub = (await myX!.extractPublicKey()).bytes;
    }
    final iEd = initiator ? node.id.pub : peerEd, rEd = initiator ? peerEd : node.id.pub;
    final iX = initiator ? myXPub : peerX, rX = initiator ? peerX : myXPub;
    transcript = [...utf8.encode('lanshare/1'), ...iEd, ...rEd, ...iX, ...rX];

    final shared = await _x.sharedSecretKey(
        keyPair: myX!, remotePublicKey: SimplePublicKey(peerX, type: KeyPairType.x25519));
    final th = await sha(transcript);
    final k1 = await _hkdf.deriveKey(secretKey: shared, nonce: th, info: utf8.encode('i2r'));
    final k2 = await _hkdf.deriveKey(secretKey: shared, nonce: th, info: utf8.encode('r2i'));
    sendKey = initiator ? k1 : k2;
    recvKey = initiator ? k2 : k1;

    if (initiator) {
      if (!await _verify('R', m['sig'])) return close();
      final sig = await _ed.sign([...utf8.encode('I'), ...transcript], keyPair: node.id.kp);
      ws.add(jsonEncode({'t': 'auth', 'sig': b64(sig.bytes)}));
      await _authed();
    } else {
      final sig = await _ed.sign([...utf8.encode('R'), ...transcript], keyPair: node.id.kp);
      ws.add(jsonEncode({'t': 'hi', 'ed': b64(node.id.pub), 'x': b64(myXPub), 'sig': b64(sig.bytes)}));
    }
  }

  Future<void> _onAuth(Map<String, dynamic> m) async {
    if (initiator || peerEd.isEmpty || authed) return close();
    if (!await _verify('I', m['sig'])) return close();
    await _authed();
  }

  Future<void> _authed() async {
    authed = true;
    _hs?.cancel();
    peerId = await idOf(peerEd);
    if (peerId == node.id.id) return close();
    final t = node.trusted[peerId];
    if (t != null) {
      if (t.ed != b64(peerEd)) {
        node.alerts.add('A paired device presented a different key. Connection blocked.');
        return close();
      }
      localOk = true;
      peerName = t.name;
    } else {
      final h = await sha([...utf8.encode('SAS'), ...transcript]);
      final n = ((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) % 1000000;
      final s = n.toString().padLeft(6, '0');
      sas = '${s.substring(0, 3)} ${s.substring(3)}';
    }
    node._attach(this);
    await send({'k': 'name', 'name': node.name});
    if (localOk) {
      await send({'k': 'ok'});
      final q = node.qrOut.remove(peerId);
      if (q != null && DateTime.now().isBefore(q.$2)) await send({'k': 'qr', 'tok': q.$1});
    } else if (node.qrToken != null) {
      // A QR code is on screen: give the scanner a moment to prove itself before asking for a code compare.
      Timer(const Duration(seconds: 4), () {
        if (!localOk && !closed) node.sasRequests.add(this);
      });
    } else {
      node.sasRequests.add(this);
    }
    _check();
  }

  void confirm() {
    if (localOk) return;
    localOk = true;
    send({'k': 'ok'});
    _check();
    node.changed();
  }

  void _check() {
    if (localOk && remoteOk && !ready) {
      ready = true;
      node.trusted[peerId!] = Trusted(b64(peerEd), peerName);
      node.saveTrusted();
      send({'k': 'sync', 'items': node.myRecent()});
      node.changed();
    }
  }

  // ── encrypted frames ──
  Future<void> send(Map<String, dynamic> m) {
    return _sq = _sq.then((_) async {
      if (closed) return;
      final ctr = sendCtr++;
      final box = await _aes.encrypt(utf8.encode(jsonEncode(m)),
          secretKey: sendKey!, nonce: _nonce(initiator ? 0 : 1, ctr));
      ws.add(jsonEncode({'t': 'e', 'n': ctr, 'c': b64([...box.cipherText, ...box.mac.bytes])}));
    }).catchError((_) => close());
  }

  Future<void> sendBin(Uint8List plain) {
    return _sq = _sq.then((_) async {
      if (closed) return;
      final ctr = sendCtr++;
      final box = await _aes.encrypt(plain, secretKey: sendKey!, nonce: _nonce(initiator ? 0 : 1, ctr));
      final b = BytesBuilder(copy: false)
        ..add(_u64(ctr))
        ..add(box.cipherText)
        ..add(box.mac.bytes);
      ws.add(b.takeBytes());
    }).catchError((_) => close());
  }

  Future<Uint8List> _decrypt(int n, List<int> b) async {
    if (n <= recvCtr || b.length < 16) throw 'bad frame';
    final box = SecretBox(b.sublist(0, b.length - 16),
        nonce: _nonce(initiator ? 1 : 0, n), mac: Mac(b.sublist(b.length - 16)));
    final p = await _aes.decrypt(box, secretKey: recvKey!); // throws if tampered
    recvCtr = n;
    return Uint8List.fromList(p);
  }

  Future<void> _onBin(Uint8List d) async {
    if (!authed || d.length < 8 + 16 + 9) return close();
    final n = ByteData.sublistView(d).getUint64(0);
    final plain = await _decrypt(n, d.sublist(8));
    await _onChunk(plain);
  }

  Future<void> _onEnc(Map<String, dynamic> m) async {
    if (!authed) return close();
    final plain = await _decrypt(m['n'] as int, unb64(m['c']));
    final j = jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
    switch (j['k']) {
      case 'name':
        var n = (j['name'] as String).trim();
        if (n.length > 40) n = n.substring(0, 40);
        peerName = n;
        if (ready && node.trusted[peerId] != null) {
          node.trusted[peerId]!.name = n;
          node.saveTrusted();
        }
        node.changed();
      case 'ok':
        remoteOk = true;
        _check();
      case 'qr':
        if (localOk) break;
        final t = j['tok'];
        if (t is String && node.qrValid(t)) {
          node.qrToken = null;
          localOk = true;
          send({'k': 'ok'});
          _check();
          node.paired.add(peerName);
        } else {
          close();
        }
      case 'msg':
        if (ready) node._onMsg(this, j);
      case 'sync':
        if (ready) {
          for (final it in (j['items'] as List).take(50)) {
            node._onMsg(this, it as Map<String, dynamic>);
          }
        }
      case 'fo':
        await _onFo(j);
      case 'fa':
        final o = outs[j['id']];
        if (o != null) {
          o.acked = j['n'] as int;
          o.poke();
        }
      case 'fe':
        final i = ins.remove(j['id']);
        if (i != null) {
          await i.raf.close();
          if (i.received == i.size) {
            i.msg.progress.value = 1;
            i.msg.status.value = 'done';
            node.persistSoon();
          } else {
            try {
              await File(i.path).delete();
            } catch (_) {}
            i.msg.status.value = 'failed';
          }
        }
      case 'fx':
        final o = outs[j['id']];
        if (o != null) {
          o.cancelled = true;
          o.poke();
        }
        await _abortIn(j['id'] as String);
    }
  }

  // ── file transfer ──
  Future<void> _onFo(Map<String, dynamic> j) async {
    if (!ready) return;
    final fid = j['id'], name = j['name'], size = j['size'];
    if (fid is! String ||
        !RegExp(r'^[0-9a-f]{16}$').hasMatch(fid) ||
        name is! String ||
        size is! int ||
        size < 0 ||
        size > Node.maxFile ||
        ins.length >= 4 ||
        ins.containsKey(fid) ||
        node._ids.contains(fid)) {
      send({'k': 'fx', 'id': j['id'] is String ? j['id'] : ''});
      return;
    }
    final path = await node.uniquePath(cleanName(name));
    final raf = await File(path).open(mode: FileMode.write);
    final m = Msg(fid, peerId!, peerName, '', DateTime.now().millisecondsSinceEpoch, false,
        kind: 'file', fileName: path.split(Platform.pathSeparator).last, size: size, path: path);
    m.status.value = 'receiving';
    ins[fid] = _In(m, raf, path, size);
    node._add(m);
    if (size == 0) return; // 'fe' follows immediately
  }

  Future<void> _onChunk(Uint8List p) async {
    if (!ready || p.length < 9) return;
    final fid = hex(p.sublist(0, 8));
    final i = ins[fid];
    if (i == null) return;
    i.received += p.length - 8;
    if (i.received > i.size) return _abortIn(fid, notify: true);
    await i.raf.writeFrom(p, 8);
    final pr = i.size == 0 ? 1.0 : i.received / i.size;
    if (pr - i.msg.progress.value > 0.004) i.msg.progress.value = pr;
    if (i.received - i.lastAck >= 524288) {
      i.lastAck = i.received;
      send({'k': 'fa', 'id': fid, 'n': i.received});
    }
  }

  Future<void> _abortIn(String fid, {bool notify = false}) async {
    final i = ins.remove(fid);
    if (i == null) return;
    try {
      await i.raf.close();
      await File(i.path).delete();
    } catch (_) {}
    i.msg.status.value = 'failed';
    if (notify) send({'k': 'fx', 'id': fid});
  }

  Future<void> pushFile(Msg m, String path, int size, void Function(int) onProgress) async {
    final o = _Out();
    outs[m.id] = o;
    final idBytes = unhex(m.id);
    final raf = await File(path).open();
    try {
      await send({'k': 'fo', 'id': m.id, 'name': m.fileName, 'size': size});
      var sent = 0;
      while (sent < size) {
        if (o.cancelled || closed) throw 'cancelled';
        while (sent - o.acked > 2 * 1024 * 1024) {
          o.wait = Completer<void>();
          await o.wait!.future.timeout(const Duration(seconds: 30));
          if (o.cancelled || closed) throw 'cancelled';
        }
        final chunk = await raf.read(65536);
        if (chunk.isEmpty) break;
        final plain = Uint8List(8 + chunk.length)
          ..setRange(0, 8, idBytes)
          ..setRange(8, 8 + chunk.length, chunk);
        await sendBin(plain);
        sent += chunk.length;
        onProgress(sent);
      }
      await send({'k': 'fe', 'id': m.id});
    } finally {
      await raf.close();
      outs.remove(m.id);
    }
  }

  void close() {
    if (closed) return;
    closed = true;
    _hs?.cancel();
    for (final k in ins.keys.toList()) {
      _abortIn(k);
    }
    for (final o in outs.values) {
      o.cancelled = true;
      o.poke();
    }
    ws.close();
    node._detach(this);
  }
}

// ═════════════════════════ node ═════════════════════════
class Node extends ChangeNotifier {
  static const maxFile = 2 * 1024 * 1024 * 1024;
  final _store = const FlutterSecureStorage();
  late Identity id;
  late String name;
  late Directory saveDir;
  int port = 0;
  final trusted = <String, Trusted>{};
  final peers = <String, Peer>{};
  final links = <String, Link>{};
  final feed = <Msg>[];
  final _ids = <String>{};
  final _all = <Link>{};
  final _cool = <String, DateTime>{};
  final qrOut = <String, (String, DateTime)>{};
  String? qrToken;
  DateTime? qrExpiry;
  final sasRequests = StreamController<Link>.broadcast();
  final alerts = StreamController<String>.broadcast();
  final paired = StreamController<String>.broadcast();
  final webRequests = StreamController<WebJoin>.broadcast();
  late final WebGate web = WebGate(this);
  bool webOn = false, webBusy = false;
  List<String> ips = [];
  int _tick = 0;
  RawDatagramSocket? _udp;
  Timer? _timer, _pt;

  void changed() => notifyListeners();
  int get connected => links.values.where((l) => l.ready).length;

  Future<void> start() async {
    id = await Identity.load(_store);
    name = await _store.read(key: 'name') ??
        (Platform.isAndroid ? 'Android ${id.id.substring(0, 4)}' : Platform.localHostname);
    final raw = await _store.read(key: 'trusted');
    if (raw != null) {
      (jsonDecode(raw) as Map<String, dynamic>).forEach((k, v) => trusted[k] = Trusted(v['ed'], v['name']));
    }
    Directory d;
    try {
      d = Platform.isAndroid ? (await getExternalStorageDirectory())! : (await getDownloadsDirectory())!;
    } catch (_) {
      d = await getApplicationDocumentsDirectory();
    }
    saveDir = Directory('${d.path}${Platform.pathSeparator}LAN Share');
    await saveDir.create(recursive: true);
    await _loadHistory();
    ips = await localIps();
    if ((await _store.read(key: 'web')) == '1') {
      try {
        await _startWeb();
        webOn = true;
      } catch (_) {}
    }

    final server = await HttpServer.bind(InternetAddress.anyIPv4, 0);
    port = server.port;
    server.listen((req) async {
      final pending = _all.where((l) => !l.authed).length;
      if (!WebSocketTransformer.isUpgradeRequest(req)) {
        // Someone typed this device's app address in a browser: send them to the secure page.
        if (webOn && web.port != 0 && req.method == 'GET') {
          var h = req.headers.host ?? '';
          if (!RegExp(r'^[0-9.]+$').hasMatch(h)) h = ips.isNotEmpty ? ips.first : 'localhost';
          req.response.statusCode = 302;
          req.response.headers.set('location', 'https://$h:${web.port}/');
        } else {
          req.response.statusCode = 403;
        }
        return req.response.close();
      }
      if (pending >= 8) {
        req.response.statusCode = 403;
        return req.response.close();
      }
      final ws = await WebSocketTransformer.upgrade(req);
      Link(this, ws, false).run();
    });
    try {
      _udp = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 45454, reuseAddress: true);
      _udp!.broadcastEnabled = true;
      _udp!.listen((e) {
        if (e == RawSocketEvent.read) {
          final d = _udp!.receive();
          if (d != null) _beacon(d);
        }
      });
    } catch (_) {}
    _timer = Timer.periodic(const Duration(seconds: 3), (_) {
      _announce();
      _sweep();
      web.sweep();
      if (++_tick % 10 == 0) _refreshIps();
    });
    _announce();
    notifyListeners();
  }

  // ── discovery ──
  Future<void> _refreshIps() async {
    final n = await localIps();
    if (n.join() != ips.join()) {
      ips = n;
      notifyListeners();
    }
  }

  void _announce() {
    final p = utf8.encode(jsonEncode({'a': 'lanshare1', 'id': id.id, 'n': name, 'p': port}));
    _udp?.send(p, InternetAddress('255.255.255.255'), 45454);
  }

  void _sweep() {
    final before = peers.length;
    peers.removeWhere((_, p) => DateTime.now().difference(p.seen).inSeconds > 10);
    qrOut.removeWhere((_, v) => DateTime.now().isAfter(v.$2));
    if (before != peers.length) notifyListeners();
  }

  void _beacon(Datagram d) {
    try {
      final m = jsonDecode(utf8.decode(d.data)) as Map<String, dynamic>;
      if (m['a'] != 'lanshare1' || m['id'] == id.id) return;
      final pid = m['id'] as String;
      final nm = (m['n'] as String).trim();
      final isNew = !peers.containsKey(pid);
      peers[pid] = Peer(pid, nm.length > 40 ? nm.substring(0, 40) : nm, d.address.address, m['p'] as int, DateTime.now());
      if (isNew) notifyListeners();
      if (trusted.containsKey(pid) &&
          !links.containsKey(pid) &&
          (id.id.compareTo(pid) < 0 || qrOut.containsKey(pid))) {
        connect(peers[pid]!);
      }
    } catch (_) {}
  }

  Future<bool> connect(Peer p, {bool force = false}) async {
    final c = _cool[p.id];
    if (!force && c != null && DateTime.now().isBefore(c)) return false;
    _cool[p.id] = DateTime.now().add(const Duration(seconds: 8));
    try {
      final ws = await WebSocket.connect('ws://${p.ip}:${p.port}').timeout(const Duration(seconds: 4));
      final l = Link(this, ws, true)..run();
      await l.begin();
      return true;
    } catch (_) {
      return false;
    }
  }

  void _attach(Link l) {
    final old = links[l.peerId];
    if (old != null && old != l) old.close();
    links[l.peerId!] = l;
    notifyListeners();
  }

  void _detach(Link l) {
    _all.remove(l);
    if (l.peerId != null && links[l.peerId] == l) links.remove(l.peerId);
    notifyListeners();
  }

  // ── trust ──
  Future<void> saveTrusted() => _store.write(
      key: 'trusted',
      value: jsonEncode(trusted.map((k, v) => MapEntry(k, {'ed': v.ed, 'name': v.name}))));

  void unpair(String pid) {
    trusted.remove(pid);
    saveTrusted();
    links[pid]?.close();
    notifyListeners();
  }

  Future<void> rename(String n) async {
    n = n.trim();
    if (n.isEmpty) return;
    name = n.length > 30 ? n.substring(0, 30) : n;
    await _store.write(key: 'name', value: name);
    for (final l in links.values.where((l) => l.ready)) {
      l.send({'k': 'name', 'name': name});
    }
    notifyListeners();
  }

  // ── QR pairing ──
  Future<String> makeQr() async {
    qrToken = b64(List.generate(16, (_) => Random.secure().nextInt(256)));
    qrExpiry = DateTime.now().add(const Duration(minutes: 3));
    return 'LANSHARE1:${jsonEncode({
          'ed': b64(id.pub), 'n': name, 'a': await localIps(), 'p': port, 't': qrToken,
        })}';
  }

  void endQr() => qrToken = null;
  bool qrValid(String t) =>
      qrToken != null && qrExpiry != null && DateTime.now().isBefore(qrExpiry!) && ctEq(qrToken!, t);

  Future<String?> pairFromQr(String raw) async {
    try {
      final j = jsonDecode(raw.substring('LANSHARE1:'.length)) as Map<String, dynamic>;
      final ed = unb64(j['ed']);
      if (ed.length != 32) return 'This code is not valid.';
      final pid = await idOf(ed);
      if (pid == id.id) return 'That is this device’s own code.';
      final nm = (j['n'] as String).trim();
      trusted[pid] = Trusted(b64(ed), nm.length > 40 ? nm.substring(0, 40) : nm); // key pinned out-of-band
      await saveTrusted();
      qrOut[pid] = (j['t'] as String, DateTime.now().add(const Duration(minutes: 2)));
      notifyListeners();
      for (final ip in (j['a'] as List).cast<String>()) {
        if (await connect(Peer(pid, nm, ip, j['p'] as int, DateTime.now()), force: true)) break;
      }
      return null;
    } catch (_) {
      return 'This code is not valid.';
    }
  }

  // ── feed ──
  List<Map<String, dynamic>> myRecent() {
    final mine = feed.where((m) => m.mine && m.kind == 'text').toList();
    final t = mine.length > 50 ? mine.sublist(mine.length - 50) : mine;
    return t.map((m) => {'id': m.id, 'text': m.text, 'ts': m.ts}).toList();
  }

  void post(String text) {
    text = text.trim();
    if (text.isEmpty) return;
    if (text.length > 20000) text = text.substring(0, 20000);
    final m = Msg(rid(), id.id, name, text, DateTime.now().millisecondsSinceEpoch, true);
    _add(m);
    for (final l in links.values.where((l) => l.ready)) {
      l.send({'k': 'msg', 'id': m.id, 'text': m.text, 'ts': m.ts});
    }
  }

  Future<void> sendFile(String path, String fname) async {
    final to = links.values.where((l) => l.ready).toList();
    if (to.isEmpty && !web.hasGuests) return alerts.add('Connect a verified device or a browser first.');
    final size = await File(path).length();
    if (size > maxFile) return alerts.add('Files over 2 GB are not supported.');
    final m = Msg(rid(), id.id, name, '', DateTime.now().millisecondsSinceEpoch, true,
        kind: 'file', fileName: cleanName(fname), size: size, path: path);
    m.status.value = 'sending';
    _add(m);
    final prog = List<int>.filled(to.length, 0);
    var failed = 0;
    await Future.wait([
      for (var i = 0; i < to.length; i++)
        to[i].pushFile(m, path, size, (s) {
          prog[i] = s;
          final tot = size == 0 ? 1.0 : prog.fold<int>(0, (a, b) => a + b) / (size * to.length);
          if (tot - m.progress.value > 0.004) m.progress.value = tot;
        }).catchError((_) {
          failed++;
        }),
    ]);
    m.progress.value = 1;
    m.status.value = (to.isNotEmpty && failed == to.length) ? 'failed' : 'done';
    persistSoon();
  }

  void _onMsg(Link l, Map<String, dynamic> j) {
    final mid = j['id'], text = j['text'];
    if (mid is! String || mid.length > 32 || text is! String || text.length > 20000) return;
    final ts = j['ts'] is int ? j['ts'] as int : DateTime.now().millisecondsSinceEpoch;
    _add(Msg(mid, l.peerId!, l.peerName, text, ts, false)); // sender identity = authenticated link
  }

  void _add(Msg m) {
    if (!_ids.add(m.id)) return;
    feed.add(m);
    feed.sort((a, b) => a.ts.compareTo(b.ts));
    if (feed.length > 500) _ids.remove(feed.removeAt(0).id);
    web.onAdd(m);
    persistSoon();
    notifyListeners();
  }

  Future<String> uniquePath(String n) async {
    final dot = n.lastIndexOf('.');
    final base = dot > 0 ? n.substring(0, dot) : n, ext = dot > 0 ? n.substring(dot) : '';
    var p = '${saveDir.path}${Platform.pathSeparator}$n';
    var i = 1;
    while (await File(p).exists()) {
      p = '${saveDir.path}${Platform.pathSeparator}$base ($i)$ext';
      i++;
    }
    return p;
  }

  // ── encrypted history ──
  Future<File> _hf() async => File('${(await getApplicationSupportDirectory()).path}${Platform.pathSeparator}history.bin');

  void persistSoon() {
    _pt?.cancel();
    _pt = Timer(const Duration(seconds: 1), _persist);
  }

  Future<void> _persist() async {
    try {
      final items = feed.where((m) => m.kind == 'text' || m.status.value == 'done' || m.status.value == 'missing').toList();
      final t = items.length > 300 ? items.sublist(items.length - 300) : items;
      final nonce = _aes.newNonce();
      final box = await _aes.encrypt(utf8.encode(jsonEncode(t.map((m) => m.toJson()).toList())),
          secretKey: id.hist, nonce: nonce);
      await (await _hf()).writeAsBytes([...nonce, ...box.cipherText, ...box.mac.bytes]);
    } catch (_) {}
  }

  Future<void> _loadHistory() async {
    try {
      final f = await _hf();
      if (!await f.exists()) return;
      final b = await f.readAsBytes();
      final box = SecretBox(b.sublist(12, b.length - 16), nonce: b.sublist(0, 12), mac: Mac(b.sublist(b.length - 16)));
      final j = jsonDecode(utf8.decode(await _aes.decrypt(box, secretKey: id.hist))) as List;
      for (final e in j) {
        final m = Msg.fromJson(e as Map<String, dynamic>);
        if (_ids.add(m.id)) feed.add(m);
      }
    } catch (_) {}
  }

  Future<void> clearHistory() async {
    feed.clear();
    _ids.clear();
    await _persist();
    notifyListeners();
  }

  // ── browser access ──
  Future<void> setWeb(bool on) async {
    if (webBusy) return;
    webBusy = true;
    notifyListeners();
    try {
      if (on) {
        await _startWeb();
      } else {
        await web.stop();
      }
      webOn = on;
      await _store.write(key: 'web', value: on ? '1' : '0');
    } catch (_) {
      webOn = false;
      alerts.add('Could not start browser access.');
    }
    webBusy = false;
    notifyListeners();
  }

  Future<void> _startWeb() async {
    var cert = await _store.read(key: 'tls_cert');
    var key = await _store.read(key: 'tls_key');
    if (cert == null || key == null) {
      final r = await Isolate.run(_genTls); // RSA keygen is slow: keep it off the UI thread
      cert = r[0];
      key = r[1];
      await _store.write(key: 'tls_cert', value: cert);
      await _store.write(key: 'tls_key', value: key);
    }
    await web.start(cert, key);
    ips = await localIps();
  }

  void postFromWeb(WebSession s, String text) {
    text = text.trim();
    if (text.isEmpty) return;
    if (text.length > 20000) text = text.substring(0, 20000);
    final m = Msg(rid(), s.id, s.display, text, DateTime.now().millisecondsSinceEpoch, false, origin: s.id);
    _add(m);
    for (final l in links.values.where((l) => l.ready)) {
      l.send({'k': 'msg', 'id': m.id, 'text': m.text, 'ts': m.ts});
    }
  }

  void webFileIn(WebSession s, String path, int size) {
    final m = Msg(rid(), s.id, s.display, '', DateTime.now().millisecondsSinceEpoch, false,
        kind: 'file', fileName: path.split(Platform.pathSeparator).last, size: size, path: path, origin: s.id);
    m.progress.value = 1;
    _add(m);
    for (final l in links.values.where((l) => l.ready)) {
      l.pushFile(m, path, size, (_) {}).catchError((_) {});
    }
  }
}

List<String> _genTls() {
  final dynamic pair = bu.CryptoUtils.generateRSAKeyPair(keySize: 2048);
  final dynamic priv = pair.privateKey, pub = pair.publicKey;
  final csr = bu.X509Utils.generateRsaCsrPem({'CN': 'LAN Share', 'O': 'LAN Share'}, priv, pub);
  final cert = bu.X509Utils.generateSelfSignedCertificate(priv, csr, 825);
  return [cert, bu.CryptoUtils.encodeRSAPrivateKeyToPem(priv)];
}

// ═════════════════════════ browser gateway (HTTPS) ═════════════════════════
class WebSession {
  WebSession(this.id, this.token, this.ip, this.label, this.expires);
  final String id, token, ip, label;
  final DateTime expires;
  final sockets = <WebSocket>[];
  final _msgTimes = <DateTime>[];
  String get display => label.isEmpty ? 'Browser $ip' : '$label (browser)';
}

class WebJoin {
  WebJoin(this.rid, this.ip, this.label, this.code) : created = DateTime.now();
  final String rid, ip, label, code;
  final DateTime created;
  String state = 'pending'; // pending | approved | denied
  WebSession? session;
  bool get stale => DateTime.now().difference(created).inSeconds > 90;
}

class WebGate {
  WebGate(this.node);
  final Node node;
  HttpServer? _srv;
  int port = 0;
  String fingerprint = '';
  final sessions = <String, WebSession>{};
  final joins = <String, WebJoin>{};
  final _rate = <String, List<DateTime>>{};
  bool get hasGuests => sessions.values.any((s) => s.sockets.isNotEmpty);

  static String _rand(int n) => base64Url.encode(List.generate(n, (_) => Random.secure().nextInt(256))).replaceAll('=', '');

  Future<void> start(String certPem, String keyPem) async {
    await stop();
    final ctx = SecurityContext()
      ..useCertificateChainBytes(utf8.encode(certPem))
      ..usePrivateKeyBytes(utf8.encode(keyPem));
    try {
      _srv = await HttpServer.bindSecure(InternetAddress.anyIPv4, 8443, ctx);
    } catch (_) {
      _srv = await HttpServer.bindSecure(InternetAddress.anyIPv4, 0, ctx);
    }
    port = _srv!.port;
    final der = base64Decode(certPem.replaceAll(RegExp(r'-----[^-]+-----|\s'), ''));
    fingerprint = hex(await sha(der)).toUpperCase().replaceAllMapped(RegExp(r'..'), (m) => '${m[0]}:').replaceFirst(RegExp(r':$'), '');
    _srv!.listen(_handle, onError: (_) {});
  }

  Future<void> stop() async {
    for (final s in sessions.values.toList()) {
      for (final w in s.sockets.toList()) {
        w.close(4401);
      }
    }
    sessions.clear();
    joins.clear();
    final s = _srv;
    _srv = null;
    port = 0;
    await s?.close(force: true);
  }

  void sweep() {
    final now = DateTime.now();
    final before = sessions.length;
    sessions.removeWhere((_, s) {
      final dead = now.isAfter(s.expires);
      if (dead) {
        for (final w in s.sockets.toList()) {
          w.close(4401);
        }
      }
      return dead;
    });
    joins.removeWhere((_, j) => j.stale);
    _rate.removeWhere((_, l) => l.every((t) => now.difference(t).inMinutes >= 10));
    if (before != sessions.length) node.changed();
  }

  void decide(WebJoin j, bool allow) {
    if (j.state != 'pending' || j.stale) return;
    if (!allow) {
      j.state = 'denied';
      return;
    }
    while (sessions.length >= 10) {
      final old = sessions.remove(sessions.keys.first);
      for (final w in old?.sockets.toList() ?? <WebSocket>[]) {
        w.close(4401);
      }
    }
    final s = WebSession(rid(), _rand(32), j.ip, j.label, DateTime.now().add(const Duration(hours: 12)));
    sessions[s.token] = s;
    j.session = s;
    j.state = 'approved';
    node.changed();
  }

  void revoke(WebSession s) {
    sessions.remove(s.token);
    for (final w in s.sockets.toList()) {
      w.close(4401);
    }
    node.changed();
  }

  // ── live events to guests ──
  Map<String, dynamic> _json(Msg m, WebSession s) => {
        'id': m.id, 'from': m.fromId, 'name': m.mine ? node.name : m.fromName, 'ts': m.ts, 'text': m.text,
        'kind': m.kind, 'fileName': m.fileName, 'size': m.size, 'status': m.status.value, 'you': m.origin == s.id,
      };

  void onAdd(Msg m) {
    if (_srv == null) return;
    if (m.kind == 'file' && m.status.value != 'done') {
      void l() {
        final v = m.status.value;
        if (v == 'done') {
          m.status.removeListener(l);
          _broadcast(m);
        } else if (v == 'failed') {
          m.status.removeListener(l);
        }
      }

      m.status.addListener(l);
    } else {
      _broadcast(m);
    }
  }

  void _broadcast(Msg m) {
    for (final s in sessions.values) {
      if (s.sockets.isEmpty) continue;
      final p = jsonEncode({'t': 'msg', 'm': _json(m, s)});
      for (final w in s.sockets) {
        w.add(p);
      }
    }
  }

  // ── request handling ──
  Future<void> _end(HttpResponse r, int code) async {
    r.statusCode = code;
    await r.close();
  }

  Future<void> _out(HttpResponse r, Object o) async {
    r.headers.contentType = ContentType.json;
    r.write(jsonEncode(o));
    await r.close();
  }

  Future<String> _body(HttpRequest r, int max) async {
    final b = BytesBuilder();
    await for (final c in r) {
      b.add(c);
      if (b.length > max) throw 'too big';
    }
    return utf8.decode(b.takeBytes());
  }

  WebSession? _auth(HttpRequest r, String ip) {
    for (final c in r.cookies) {
      if (c.name == 'lsid') {
        final s = sessions[c.value];
        if (s != null && DateTime.now().isBefore(s.expires) && s.ip == ip) return s; // bound to the approved IP
      }
    }
    return null;
  }

  Future<void> _handle(HttpRequest req) async {
    final res = req.response;
    try {
      res.headers
        ..set('X-Content-Type-Options', 'nosniff')
        ..set('Referrer-Policy', 'no-referrer')
        ..set('Cache-Control', 'no-store')
        ..set('Content-Security-Policy',
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self' wss:; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
      final host = req.headers.value('host') ?? '';
      // IP or localhost only: blocks DNS-rebinding style requests.
      if (!RegExp(r'^(\d{1,3}(\.\d{1,3}){3}|localhost)(:\d+)?$').hasMatch(host)) return _end(res, 400);
      final path = req.uri.path;
      final ip = req.connectionInfo?.remoteAddress.address ?? '';
      if (!path.startsWith('/api/')) {
        if (req.method != 'GET') return _end(res, 405);
        return _static(res, path);
      }
      final isFile = path.startsWith('/api/file/') && req.method == 'GET';
      if (!isFile && path != '/api/ws' && req.headers.value('x-ls') != '1') return _end(res, 403);
      final s = _auth(req, ip);
      switch (path) {
        case '/api/hello':
          return _out(res, {'name': node.name, 'id': node.id.id});
        case '/api/join':
          return req.method == 'POST' ? _join(req, ip) : _poll(req, ip);
        case '/api/me':
          if (s == null) return _end(res, 401);
          return _out(res, {'name': node.name, 'id': node.id.id, 'gid': s.id});
        case '/api/logout':
          if (s != null) revoke(s);
          res.headers.add('set-cookie', 'lsid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0');
          return _end(res, 200);
        case '/api/ws':
          if (s == null) return _end(res, 401);
          return _ws(req, s);
        case '/api/upload':
          if (s == null) return _end(res, 401);
          if (req.method != 'POST') return _end(res, 405);
          return _upload(req, s);
      }
      if (isFile) {
        if (s == null) return _end(res, 401);
        return _download(res, Uri.decodeComponent(path.substring('/api/file/'.length)));
      }
      return _end(res, 404);
    } catch (_) {
      try {
        await res.close();
      } catch (_) {}
    }
  }

  Future<void> _static(HttpResponse res, String path) async {
    String body, type;
    switch (path) {
      case '/':
        body = webIndex;
        type = 'text/html; charset=utf-8';
      case '/app.css':
        body = webCss;
        type = 'text/css; charset=utf-8';
      case '/app.js':
        body = webJs;
        type = 'application/javascript; charset=utf-8';
      default:
        return _end(res, 404);
    }
    res.headers.set('content-type', type);
    res.write(body);
    await res.close();
  }

  Future<void> _join(HttpRequest req, String ip) async {
    final res = req.response;
    if (!node.webOn) return _end(res, 403);
    final now = DateTime.now();
    final hist = _rate[ip] ??= [];
    hist.removeWhere((t) => now.difference(t).inMinutes >= 10);
    final live = joins.values.where((j) => j.state == 'pending' && !j.stale);
    if (hist.length >= 5 || live.length >= 5 || live.any((j) => j.ip == ip)) return _end(res, 429);
    hist.add(now);
    var label = '';
    try {
      final b = jsonDecode(await _body(req, 1024)) as Map<String, dynamic>;
      label = ((b['label'] as String?) ?? '').replaceAll(RegExp(r'[\x00-\x1f<>]'), '').trim();
      if (label.length > 30) label = label.substring(0, 30);
    } catch (_) {}
    final j = WebJoin(_rand(16), ip, label, Random.secure().nextInt(1000000).toString().padLeft(6, '0'));
    joins[j.rid] = j;
    node.webRequests.add(j);
    return _out(res, {'rid': j.rid, 'code': j.code});
  }

  Future<void> _poll(HttpRequest req, String ip) async {
    final res = req.response;
    final j = joins[req.uri.queryParameters['rid']];
    if (j == null || j.ip != ip) return _end(res, 404);
    if (j.stale && j.state == 'pending') {
      joins.remove(j.rid);
      return _out(res, {'state': 'expired'});
    }
    if (j.state == 'approved' && j.session != null) {
      joins.remove(j.rid);
      res.headers.add('set-cookie', 'lsid=${j.session!.token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200');
      return _out(res, {'state': 'approved'});
    }
    if (j.state == 'denied') joins.remove(j.rid);
    return _out(res, {'state': j.state});
  }

  Future<void> _ws(HttpRequest req, WebSession s) async {
    final host = req.headers.value('host') ?? '';
    if (!WebSocketTransformer.isUpgradeRequest(req) || req.headers.value('origin') != 'https://$host') {
      return _end(req.response, 403);
    }
    final ws = await WebSocketTransformer.upgrade(req);
    s.sockets.add(ws);
    node.changed();
    final all = node.feed.where((m) => m.kind == 'text' || (m.kind == 'file' && m.status.value == 'done')).toList();
    final last = all.length > 100 ? all.sublist(all.length - 100) : all;
    ws.add(jsonEncode({'t': 'hist', 'items': [for (final m in last) _json(m, s)]}));
    ws.listen((d) {
      if (d is! String || d.length > 70000) return;
      try {
        final j = jsonDecode(d) as Map<String, dynamic>;
        if (j['t'] == 'text' && j['text'] is String) {
          final now = DateTime.now();
          s._msgTimes.removeWhere((t) => now.difference(t).inSeconds > 10);
          if (s._msgTimes.length >= 20) return; // flood guard
          s._msgTimes.add(now);
          node.postFromWeb(s, j['text'] as String);
        }
      } catch (_) {}
    }, onDone: () {
      s.sockets.remove(ws);
      node.changed();
    }, onError: (_) {});
  }

  Future<void> _upload(HttpRequest req, WebSession s) async {
    final res = req.response;
    final len = req.contentLength;
    if (len < 0 || len > Node.maxFile) return _end(res, len < 0 ? 411 : 413);
    final name = cleanName(Uri.decodeComponent(req.headers.value('x-file-name') ?? 'file'));
    final path = await node.uniquePath(name);
    final sink = File(path).openWrite();
    var n = 0, bad = false;
    try {
      await sink.addStream(req.map((c) {
        n += c.length;
        if (n > len) throw 'too big';
        return c;
      }));
    } catch (_) {
      bad = true;
    }
    await sink.close();
    if (bad || n != len) {
      try {
        await File(path).delete();
      } catch (_) {}
      return _end(res, 400);
    }
    node.webFileIn(s, path, n);
    return _out(res, {'ok': true});
  }

  Future<void> _download(HttpResponse res, String id) async {
    // Only files that are in the shared feed can be fetched, by id. Never by path.
    final m = node.feed.where((m) => m.id == id && m.kind == 'file' && m.status.value == 'done' && m.path != null).firstOrNull;
    if (m == null) return _end(res, 404);
    final f = File(m.path!);
    if (!await f.exists()) return _end(res, 404);
    final name = m.fileName ?? 'file';
    final safe = name.replaceAll(RegExp(r'[^\x20-\x7e]|["\\]'), '_');
    res.headers
      ..contentType = ContentType.binary
      ..set('Content-Disposition', 'attachment; filename="$safe"; filename*=UTF-8\'\'${Uri.encodeComponent(name)}');
    res.contentLength = await f.length();
    await res.addStream(f.openRead());
    await res.close();
  }
}

// ═════════════════════════ design system ═════════════════════════
// One grid (8 px), three primitives (circle, square, triangle), three signal colours.
class Tk {
  Tk(this.dark);
  final bool dark;
  static Tk of(BuildContext c) => Tk(Theme.of(c).brightness == Brightness.dark);
  Color get ground => dark ? const Color(0xFF0A0E1A) : const Color(0xFFF8F9FC);
  Color get panel => dark ? const Color(0xFF121826) : const Color(0xFFFFFFFF);
  Color get panelElevated => dark ? const Color(0xFF1A2234) : const Color(0xFFF0F2F8);
  Color get line => dark ? const Color(0xFF263048) : const Color(0xFFE1E5EE);
  Color get ink => dark ? const Color(0xFFF0F2FA) : const Color(0xFF0D1120);
  Color get inkSecondary => dark ? const Color(0xFF9AA4C0) : const Color(0xFF5C6785);
  Color get mute => dark ? const Color(0xFF7A84A8) : const Color(0xFF717C9A);
  Color get blue => dark ? const Color(0xFF7A94FF) : const Color(0xFF2D55E8);
  Color get blueSoft => dark ? const Color(0xFF2D3A5E) : const Color(0xFFE8ECFA);
  Color get onBlue => dark ? const Color(0xFF0A0E1A) : Colors.white;
  static const red = Color(0xFFE85D4D);
  static const redSoft = Color(0xFFFDECEA);
  static const yellow = Color(0xFFF5C042);
  static const yellowSoft = Color(0xFFFFF4E0);
  static const green = Color(0xFF2EC47D);
  static const greenSoft = Color(0xFFE8F9F0);
}

ThemeData theme(Brightness b) {
  final t = Tk(b == Brightness.dark);
  return ThemeData(
    useMaterial3: true,
    brightness: b,
    colorScheme: ColorScheme.fromSeed(seedColor: t.blue, brightness: b)
        .copyWith(primary: t.blue, onPrimary: t.onBlue, surface: t.panel, onSurface: t.ink, surfaceContainerHighest: t.panelElevated),
    scaffoldBackgroundColor: t.ground,
    dividerColor: t.line,
    visualDensity: VisualDensity.adaptivePlatformDensity,
    fontFamily: 'Inter',
    textTheme: TextTheme(
      displayLarge: TextStyle(fontWeight: FontWeight.w800, color: t.ink, letterSpacing: -0.5),
      displayMedium: TextStyle(fontWeight: FontWeight.w700, color: t.ink, letterSpacing: -0.3),
      displaySmall: TextStyle(fontWeight: FontWeight.w700, color: t.ink, letterSpacing: -0.2),
      headlineLarge: TextStyle(fontWeight: FontWeight.w700, color: t.ink, letterSpacing: -0.2),
      headlineMedium: TextStyle(fontWeight: FontWeight.w600, color: t.ink),
      headlineSmall: TextStyle(fontWeight: FontWeight.w600, color: t.ink),
      titleLarge: TextStyle(fontWeight: FontWeight.w600, color: t.ink),
      titleMedium: TextStyle(fontWeight: FontWeight.w600, color: t.ink),
      titleSmall: TextStyle(fontWeight: FontWeight.w600, color: t.ink),
      bodyLarge: TextStyle(color: t.ink, height: 1.5),
      bodyMedium: TextStyle(color: t.ink, height: 1.5),
      bodySmall: TextStyle(color: t.inkSecondary, height: 1.4),
      labelLarge: TextStyle(fontWeight: FontWeight.w600, color: t.ink),
      labelMedium: TextStyle(fontWeight: FontWeight.w500, color: t.ink),
      labelSmall: TextStyle(fontWeight: FontWeight.w500, color: t.ink),
    ).apply(bodyColor: t.ink, displayColor: t.ink),
    navigationBarTheme: NavigationBarThemeData(
      backgroundColor: t.panel,
      height: 72,
      indicatorColor: t.blueSoft,
      indicatorShape: const RoundedRectangleBorder(borderRadius: BorderRadius.all(Radius.circular(16))),
      labelTextStyle: WidgetStatePropertyAll(TextStyle(fontSize: 12, fontWeight: FontWeight.w600, color: t.ink)),
      iconTheme: WidgetStatePropertyAll(IconThemeData(size: 24, color: t.inkSecondary)),
    ),
    dialogTheme: DialogThemeData(
      backgroundColor: t.panel,
      elevation: 0,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16)),
      titleTextStyle: TextStyle(fontSize: 20, fontWeight: FontWeight.w700, color: t.ink),
      contentTextStyle: TextStyle(fontSize: 15, color: t.inkSecondary, height: 1.5),
    ),
    cardTheme: CardThemeData(
      color: t.panel,
      elevation: 0,
      surfaceTintColor: Colors.transparent,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(16), side: BorderSide(color: t.line, width: 0.5)),
      margin: EdgeInsets.zero,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        backgroundColor: t.blue,
        foregroundColor: t.onBlue,
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
        shape: const StadiumBorder(),
        textStyle: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600, letterSpacing: 0.1),
        minimumSize: const Size(0, 48),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        foregroundColor: t.blue,
        side: BorderSide(color: t.blue, width: 1.5),
        padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
        shape: const StadiumBorder(),
        textStyle: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600, letterSpacing: 0.1),
        minimumSize: const Size(0, 48),
      ),
    ),
    textButtonTheme: TextButtonThemeData(
      style: TextButton.styleFrom(
        foregroundColor: t.blue,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
        shape: const StadiumBorder(),
        textStyle: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600, letterSpacing: 0.1),
      ),
    ),
    inputDecorationTheme: InputDecorationTheme(
      filled: true,
      fillColor: t.ground,
      contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 16),
      border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: t.line, width: 1)),
      enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: t.line, width: 1)),
      focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: t.blue, width: 2)),
      errorBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide(color: Tk.red, width: 1)),
      hintStyle: TextStyle(color: t.mute, fontWeight: FontWeight.w400),
      labelStyle: TextStyle(color: t.inkSecondary, fontWeight: FontWeight.w500),
      floatingLabelStyle: TextStyle(color: t.blue, fontWeight: FontWeight.w600),
    ),
    snackBarTheme: SnackBarThemeData(
      backgroundColor: t.panelElevated,
      contentTextStyle: TextStyle(color: t.ink, fontSize: 14, height: 1.4),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      behavior: SnackBarBehavior.floating,
      elevation: 8,
    ),
    tooltipTheme: TooltipThemeData(
      decoration: BoxDecoration(color: t.ink.withOpacity(0.9), borderRadius: BorderRadius.circular(8)),
      textStyle: TextStyle(color: t.ground, fontSize: 12, fontWeight: FontWeight.w500),
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      preferBelow: false,
    ),
    dividerTheme: DividerThemeData(color: t.line, thickness: 0.5, space: 1),
    listTileTheme: ListTileThemeData(
      contentPadding: const EdgeInsets.symmetric(horizontal: 16, vertical: 4),
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
      tileColor: Colors.transparent,
      selectedTileColor: t.blueSoft,
      iconColor: t.inkSecondary,
      textColor: t.ink,
      titleTextStyle: TextStyle(fontSize: 16, fontWeight: FontWeight.w600, color: t.ink),
      subtitleTextStyle: TextStyle(fontSize: 13, color: t.inkSecondary),
    ),
  );
}

/// Logo: circle · square · triangle.
class MarkPainter extends CustomPainter {
  MarkPainter(this.blue);
  final Color blue;
  @override
  void paint(Canvas c, Size s) {
    final h = s.height;
    c.drawCircle(Offset(h / 2, h / 2), h / 2, Paint()..color = blue);
    c.drawRect(Rect.fromLTWH(h * 1.25, 0, h, h), Paint()..color = Tk.red);
    final p = Path()
      ..moveTo(h * 2.5 + h / 2, 0)
      ..lineTo(h * 3.5, h)
      ..lineTo(h * 2.5, h)
      ..close();
    c.drawPath(p, Paint()..color = Tk.yellow);
  }

  @override
  bool shouldRepaint(MarkPainter o) => o.blue != blue;
}

class Wordmark extends StatelessWidget {
  const Wordmark({super.key});
  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    return Row(mainAxisSize: MainAxisSize.min, children: [
      CustomPaint(size: const Size(42, 12), painter: MarkPainter(t.blue)),
      const SizedBox(width: 10),
      ShaderMask(
        shaderCallback: (bounds) => LinearGradient(
          colors: [t.blue, t.blue.withOpacity(0.7)],
        ).createShader(bounds),
        child: Text('LAN Share', style: TextStyle(fontSize: 20, fontWeight: FontWeight.w800, letterSpacing: -0.4, color: t.ink)),
      ),
    ]);
  }
}

/// A device's visual fingerprint: a mirrored 3×3 composition of circles, squares, quarter-discs and triangles
/// generated from its identity hash. Same device → same glyph on every screen.
class GlyphPainter extends CustomPainter {
  GlyphPainter(this.id, {this.glow = false});
  final String id;
  final bool glow;
  static const _pal = [Color(0xFF7A94FF), Tk.red, Tk.yellow];
  @override
  void paint(Canvas c, Size s) {
    final b = unhex(id.padRight(16, '0').substring(0, 16));
    final r = s.width * 0.22;
    final rr = RRect.fromRectAndRadius(Offset.zero & s, Radius.circular(r));
    
    // Subtle background
    c.drawRRect(rr, Paint()..color = const Color(0xFF0D112A));
    
    if (glow) {
      // Outer glow
      final glowPaint = Paint()
        ..color = _pal[b[0] % 3].withOpacity(0.15)
        ..maskFilter = const MaskFilter.blur(BlurStyle.normal, 8);
      c.drawRRect(rr.inflate(4), glowPaint);
    }
    
    c.save();
    c.clipRRect(rr);
    final cell = s.width / 3;
    for (var row = 0; row < 3; row++) {
      for (var col = 0; col < 3; col++) {
        final v = b[row * 2 + (col == 2 ? 0 : col)];
        final shape = v & 3, color = ((v >> 2) & 3) % 3, rot = (v >> 4) & 3;
        final p = Paint()..color = _pal[color];
        final h = cell / 2 * 0.82;
        c.save();
        c.translate(col * cell + cell / 2, row * cell + cell / 2);
        if (col == 2) c.scale(-1, 1);
        c.rotate(rot * pi / 2);
        switch (shape) {
          case 0:
            c.drawCircle(Offset.zero, h, p);
          case 1:
            c.drawRect(Rect.fromCenter(center: Offset.zero, width: h * 2, height: h * 2), p);
          case 2:
            c.drawArc(Rect.fromCircle(center: Offset(-h, -h), radius: h * 2), 0, pi / 2, true, p);
          default:
            c.drawPath(Path()..moveTo(-h, -h)..lineTo(h, h)..lineTo(-h, h)..close(), p);
        }
        c.restore();
      }
    }
    c.restore();
    
    // Subtle inner border
    c.drawRRect(rr, Paint()..color = const Color(0xFF2A3150)..style = PaintingStyle.stroke..strokeWidth = 0.5);
  }

  @override
  bool shouldRepaint(GlyphPainter o) => o.id != id || o.glow != glow;
}

class Glyph extends StatelessWidget {
  const Glyph(this.id, {super.key, this.size = 40, this.glow = false});
  final String id;
  final double size;
  final bool glow;
  @override
  Widget build(BuildContext context) =>
      RepaintBoundary(child: CustomPaint(size: Size.square(size), painter: GlyphPainter(id, glow: glow)));
}

/// Status marker: shape encodes state. ● verified  ▲ awaiting  □ paired  ○ nearby
class MarkerPainter extends CustomPainter {
  MarkerPainter(this.shape, this.color, {this.pulse = false, this.animationValue = 1.0});
  final int shape;
  final Color color;
  final bool pulse;
  final double animationValue;
  
  @override
  void paint(Canvas c, Size s) {
    final r = Offset.zero & s;
    final center = r.center;
    final radius = s.width / 2;
    
    if (pulse && shape == 0) {
      // Pulsing ring for connected state
      final pulsePaint = Paint()
        ..color = color.withOpacity(0.3 * (1 - animationValue))
        ..style = PaintingStyle.stroke
        ..strokeWidth = 2;
      final pulseRadius = radius * (1 + 0.5 * animationValue);
      c.drawCircle(center, pulseRadius, pulsePaint);
    }
    
    final fill = Paint()..color = color;
    final stroke = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 2;
    
    switch (shape) {
      case 0: // Connected - filled circle
        c.drawCircle(center, radius, fill);
      case 1: // Awaiting - triangle
        c.drawPath(Path()
          ..moveTo(center.dx, 0)
          ..lineTo(s.width, s.height)
          ..lineTo(0, s.height)
          ..close(), fill);
      case 2: // Paired - rounded square
        c.drawRRect(RRect.fromRectAndRadius(r.deflate(1), Radius.circular(2)), stroke);
      default: // Nearby - outlined circle
        c.drawCircle(center, radius - 1, stroke);
    }
  }

  @override
  bool shouldRepaint(MarkerPainter o) => o.shape != shape || o.color != color || o.pulse != pulse || o.animationValue != animationValue;
}

class Marker extends StatefulWidget {
  const Marker(this.shape, this.color, {super.key, this.size = 12, this.pulse = false});
  final int shape;
  final Color color;
  final double size;
  final bool pulse;
  
  @override
  State<Marker> createState() => _MarkerState();
}

class _MarkerState extends State<Marker> with SingleTickerProviderStateMixin {
  late AnimationController _controller;
  
  @override
  void initState() {
    super.initState();
    if (widget.pulse) {
      _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 1500))
        ..repeat(reverse: true);
    }
  }
  
  @override
  void didUpdateWidget(Marker oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.pulse != oldWidget.pulse) {
      if (widget.pulse) {
        _controller = AnimationController(vsync: this, duration: const Duration(milliseconds: 1500))
          ..repeat(reverse: true);
      } else {
        _controller.stop();
        _controller.dispose();
      }
    }
  }
  
  @override
  void dispose() {
    if (widget.pulse) _controller.dispose();
    super.dispose();
  }
  
  @override
  Widget build(BuildContext context) {
    if (widget.pulse) {
      return AnimatedBuilder(
        animation: _controller,
        builder: (_, __) => CustomPaint(
          size: Size.square(widget.size),
          painter: MarkerPainter(widget.shape, widget.color, pulse: true, animationValue: _controller.value),
        ),
      );
    }
    return CustomPaint(size: Size.square(widget.size), painter: MarkerPainter(widget.shape, widget.color));
  }
}

class CompositionPainter extends CustomPainter {
  CompositionPainter(this.t);
  final Tk t;
  @override
  void paint(Canvas c, Size s) {
    final u = s.width / 4;
    // Subtle gradient circles
    final bluePaint = Paint()..shader = RadialGradient(
      colors: [t.blue.withOpacity(0.9), t.blue.withOpacity(0.3)],
      center: Alignment.center,
      radius: 1.0,
    ).createShader(Rect.fromCircle(center: Offset(u * 1.4, u * 1.6), radius: u));
    c.drawCircle(Offset(u * 1.4, u * 1.6), u, bluePaint);
    
    final redPaint = Paint()..shader = RadialGradient(
      colors: [Tk.red.withOpacity(0.9), Tk.red.withOpacity(0.3)],
      center: Alignment.center,
      radius: 1.0,
    ).createShader(Rect.fromCenter(center: Offset(u * 2.35, u * 1.95), width: u * 1.5, height: u * 1.5));
    c.drawRect(Rect.fromLTWH(u * 1.6, u * 1.2, u * 1.5, u * 1.5), redPaint);
    
    final yellowPaint = Paint()..shader = RadialGradient(
      colors: [Tk.yellow.withOpacity(0.95), Tk.yellow.withOpacity(0.4)],
      center: Alignment.center,
      radius: 1.0,
    ).createShader(Rect.fromLTRB(u * 1.8, u * 1.5, u * 3.9, u * 3.4));
    c.drawPath(
        Path()..moveTo(u * 2.8, u * 1.5)..lineTo(u * 3.9, u * 3.4)..lineTo(u * 1.8, u * 3.4)..close(),
        yellowPaint);
  }

  @override
  bool shouldRepaint(CompositionPainter o) => o.t.dark != t.dark;
}

class Empty extends StatelessWidget {
  const Empty(this.title, this.body, {super.key, this.icon});
  final String title, body;
  final Widget? icon;
  
  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(40),
        child: Column(mainAxisSize: MainAxisSize.min, children: [
          icon ?? CustomPaint(size: const Size(160, 160), painter: CompositionPainter(t)),
          const SizedBox(height: 28),
          Text(title, textAlign: TextAlign.center, style: TextStyle(fontSize: 20, fontWeight: FontWeight.w700, color: t.ink, letterSpacing: -0.3)),
          const SizedBox(height: 10),
          ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 320),
              child: Text(body, textAlign: TextAlign.center, style: TextStyle(color: t.mute, height: 1.5, fontSize: 15))),
        ]),
      ),
    );
  }
}

class Pill extends StatelessWidget {
  const Pill(this.label, {super.key, this.onTap, this.filled = false, this.icon, this.variant = PillVariant.primary});
  final String label;
  final VoidCallback? onTap;
  final bool filled;
  final IconData? icon;
  final PillVariant variant;
  
  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    Color bg, fg, borderColor;
    switch (variant) {
      case PillVariant.primary:
        bg = filled ? t.blue : Colors.transparent;
        fg = filled ? t.onBlue : t.blue;
        borderColor = t.blue;
      case PillVariant.success:
        bg = filled ? Tk.green : Colors.transparent;
        fg = filled ? Colors.white : Tk.green;
        borderColor = Tk.green;
      case PillVariant.warning:
        bg = filled ? Tk.yellow : Colors.transparent;
        fg = filled ? const Color(0xFF1A1A1A) : Tk.yellow;
        borderColor = Tk.yellow;
      case PillVariant.danger:
        bg = filled ? Tk.red : Colors.transparent;
        fg = filled ? Colors.white : Tk.red;
        borderColor = Tk.red;
      case PillVariant.ghost:
        bg = filled ? t.blueSoft : Colors.transparent;
        fg = t.blue;
        borderColor = t.blue;
    }
    return Material(
      color: bg,
      shape: StadiumBorder(side: BorderSide(color: borderColor, width: filled ? 0 : 1.5)),
      child: InkWell(
        customBorder: const StadiumBorder(),
        onTap: onTap,
        borderRadius: BorderRadius.circular(24),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 11),
          child: Row(mainAxisSize: MainAxisSize.min, children: [
            if (icon != null) ...[Icon(icon, size: 18, color: fg), const SizedBox(width: 8)],
            Text(label, style: TextStyle(color: fg, fontWeight: FontWeight.w600, fontSize: 14, letterSpacing: 0.1)),
          ]),
        ),
      ),
    );
  }
}

enum PillVariant { primary, success, warning, danger, ghost }

// ═════════════════════════ app shell ═════════════════════════
Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final node = Node();
  await node.start();
  runApp(App(node));
}

class App extends StatelessWidget {
  const App(this.node, {super.key});
  final Node node;
  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'LAN Share',
        debugShowCheckedModeBanner: false,
        theme: theme(Brightness.light),
        darkTheme: theme(Brightness.dark),
        home: Home(node),
      );
}

class Home extends StatefulWidget {
  const Home(this.node, {super.key});
  final Node node;
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  int tab = 0;
  final _subs = <StreamSubscription>[];

  @override
  void initState() {
    super.initState();
    final n = widget.node;
    _subs.add(n.sasRequests.stream.listen(_askSas));
    _subs.add(n.alerts.stream.listen(_toast));
    _subs.add(n.paired.stream.listen((name) => _toast('Paired with $name')));
    _subs.add(n.webRequests.stream.listen(_askWeb));
  }

  @override
  void dispose() {
    for (final s in _subs) {
      s.cancel();
    }
    super.dispose();
  }

  void _toast(String m) {
    if (mounted) {
      ScaffoldMessenger.of(context)
        ..hideCurrentSnackBar()
        ..showSnackBar(SnackBar(content: Text(m), behavior: SnackBarBehavior.floating));
    }
  }

  void _askWeb(WebJoin j) {
    if (!mounted) return;
    final t = Tk.of(context);
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: const Text('Allow browser access?', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('${j.label.isEmpty ? 'A browser' : j.label} at ${j.ip} wants to join.', style: TextStyle(color: t.mute)),
          const SizedBox(height: 16),
          Center(
              child: Text('${j.code.substring(0, 3)} ${j.code.substring(3)}',
                  style: TextStyle(fontSize: 40, fontWeight: FontWeight.w800, letterSpacing: 6, color: t.ink))),
          const SizedBox(height: 12),
          Text('Allow only if this is the code shown in that browser. Guests can read the shared feed and send text and files.',
              style: TextStyle(color: t.mute, fontSize: 13, height: 1.4)),
        ]),
        actions: [
          TextButton(
              onPressed: () {
                widget.node.web.decide(j, false);
                Navigator.pop(ctx);
              },
              child: const Text('Deny')),
          FilledButton(
              onPressed: () {
                widget.node.web.decide(j, true);
                Navigator.pop(ctx);
              },
              child: const Text('Allow')),
        ],
      ),
    );
  }

  void _askSas(Link l) {
    if (!mounted || l.closed || l.localOk) return;
    final t = Tk.of(context);
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        title: Row(children: [
          Glyph(l.peerId ?? '', size: 40),
          const SizedBox(width: 12),
          Expanded(child: Text('Pair with ${l.peerName}?', style: const TextStyle(fontSize: 18, fontWeight: FontWeight.w700))),
        ]),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          Text('Both screens must show exactly this code.', style: TextStyle(color: t.mute)),
          const SizedBox(height: 20),
          Text(l.sas, style: TextStyle(fontSize: 40, fontWeight: FontWeight.w800, letterSpacing: 6, color: t.ink)),
        ]),
        actions: [
          TextButton(
              onPressed: () {
                l.close();
                Navigator.pop(ctx);
              },
              child: const Text('Codes differ')),
          FilledButton(
              onPressed: () {
                l.confirm();
                Navigator.pop(ctx);
              },
              child: const Text('Codes match')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final node = widget.node;
    final t = Tk.of(context);
    return ListenableBuilder(
      listenable: node,
      builder: (context, _) {
        final wide = MediaQuery.sizeOf(context).width >= 840;
        final feed = FeedPanel(node);
        final devices = DevicesPanel(node);
        if (wide) {
          return Scaffold(
            body: SafeArea(
              child: Row(children: [
                SizedBox(width: 360, child: ColoredBox(color: t.panel, child: devices)),
                VerticalDivider(width: 1, color: t.line),
                Expanded(child: feed),
              ]),
            ),
          );
        }
        return Scaffold(
          body: SafeArea(
            child: IndexedStack(index: tab, children: [feed, ColoredBox(color: t.panel, child: devices)]),
          ),
          bottomNavigationBar: NavigationBar(
            selectedIndex: tab,
            onDestinationSelected: (i) => setState(() => tab = i),
            destinations: [
              const NavigationDestination(icon: Icon(Icons.chat_bubble_outline), selectedIcon: Icon(Icons.chat_bubble), label: 'Shared'),
              NavigationDestination(
                icon: Badge(isLabelVisible: node.connected > 0, label: Text('${node.connected}'), child: const Icon(Icons.hexagon_outlined)),
                selectedIcon: const Icon(Icons.hexagon),
                label: 'Devices',
              ),
            ],
          ),
        );
      },
    );
  }
}

// ═════════════════════════ devices ═════════════════════════
class DevicesPanel extends StatelessWidget {
  const DevicesPanel(this.node, {super.key});
  final Node node;

  Future<void> _rename(BuildContext context) async {
    final c = TextEditingController(text: node.name);
    final v = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Device name'),
        content: TextField(controller: c, autofocus: true, maxLength: 30, decoration: const InputDecoration(hintText: 'Enter device name')),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, c.text), child: const Text('Save name')),
        ],
      ),
    );
    if (v != null) node.rename(v);
  }

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    final ids = {...node.peers.keys, ...node.trusted.keys}.where((i) => i != node.id.id).toList();
    final fp = node.id.id.replaceAllMapped(RegExp(r'.{4}'), (m) => '${m[0]} ').trim();
    return CustomScrollView(slivers: [
      SliverPadding(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 24),
        sliver: SliverList.list(children: [
          // This device card
          _ThisDeviceCard(node: node, fingerprint: fp, onRename: () => _rename(context), onClearHistory: node.clearHistory),
          const SizedBox(height: 16),
          // Pair button
          SizedBox(
            width: double.infinity,
            child: Pill('Pair with QR code', filled: true, icon: Icons.qr_code_2, variant: PillVariant.primary,
                onTap: () => Navigator.push(context, MaterialPageRoute(builder: (_) => PairPage(node)))),
          ),
          const SizedBox(height: 16),
          // Browser access card
          BrowserCard(node),
          const SizedBox(height: 16),
          // Devices list
          if (ids.isEmpty)
            _EmptyState(title: 'Looking for devices', body: 'Open LAN Share on another device connected to this Wi‑Fi. It will appear here.')
          else
            _DevicesList(node: node, ids: ids),
        ]),
      ),
    ]);
  }
}

class _ThisDeviceCard extends StatelessWidget {
  const _ThisDeviceCard({required this.node, required this.fingerprint, required this.onRename, required this.onClearHistory});
  final Node node;
  final String fingerprint;
  final VoidCallback onRename, onClearHistory;

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(20),
        child: Row(children: [
          Container(
            decoration: BoxDecoration(
              borderRadius: BorderRadius.circular(18),
              gradient: LinearGradient(colors: [t.blue, t.blue.withOpacity(0.7)], begin: Alignment.topLeft, end: Alignment.bottomRight),
              boxShadow: [BoxShadow(color: t.blue.withOpacity(0.3), blurRadius: 16, offset: const Offset(0, 8))],
            ),
            padding: const EdgeInsets.all(4),
            child: Glyph(node.id.id, size: 56, glow: true),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: InkWell(
              onTap: onRename,
              borderRadius: BorderRadius.circular(12),
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Row(children: [
                    Expanded(child: Text(node.name, maxLines: 1, overflow: TextOverflow.ellipsis,
                        style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800, letterSpacing: -0.3, color: t.ink))),
                    Icon(Icons.edit_outlined, size: 18, color: t.mute),
                  ]),
                  const SizedBox(height: 4),
                  Text(fingerprint, style: TextStyle(fontSize: 12, color: t.mute, letterSpacing: 0.5, fontFamily: 'monospace')),
                ]),
              ),
            ),
          ),
          PopupMenuButton<String>(
            icon: Icon(Icons.more_horiz, color: t.mute),
            onSelected: (v) {
              if (v == 'r') onRename();
              if (v == 'c') onClearHistory();
            },
            itemBuilder: (_) => const [
              PopupMenuItem(value: 'r', child: Row(children: [Icon(Icons.edit_outlined, size: 18), SizedBox(width: 8), Text('Rename this device')])),
              PopupMenuItem(value: 'c', child: Row(children: [Icon(Icons.delete_sweep_outlined, size: 18, color: Tk.red), SizedBox(width: 8), Text('Clear history', style: TextStyle(color: Tk.red))])),
            ],
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
          ),
        ]),
      ),
    );
  }
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({required this.title, required this.body});
  final String title, body;

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    return SizedBox(
      height: 280,
      child: Center(
        child: Padding(
          padding: const EdgeInsets.all(32),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Container(
              width: 120, height: 120,
              decoration: BoxDecoration(
                shape: BoxShape.circle,
                color: t.blueSoft,
              ),
              child: Icon(Icons.wifi_find, size: 56, color: t.blue),
            ),
            const SizedBox(height: 24),
            Text(title, textAlign: TextAlign.center, style: TextStyle(fontSize: 20, fontWeight: FontWeight.w700, color: t.ink, letterSpacing: -0.3)),
            const SizedBox(height: 10),
            ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 320),
                child: Text(body, textAlign: TextAlign.center, style: TextStyle(color: t.mute, height: 1.5, fontSize: 15))),
          ]),
        ),
      ),
    );
  }
}

class _DevicesList extends StatelessWidget {
  const _DevicesList({required this.node, required this.ids});
  final Node node;
  final List<String> ids;

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    return Column(children: [
      Padding(
        padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 8),
        child: Row(children: [
          Text('AVAILABLE DEVICES', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w700, color: t.mute, letterSpacing: 1.2)),
        ]),
      ),
      ListView.separated(
        shrinkWrap: true,
        physics: const NeverScrollableScrollPhysics(),
        itemCount: ids.length,
        separatorBuilder: (_, __) => const SizedBox(height: 8),
        itemBuilder: (_, i) => _DeviceTile(node: node, pid: ids[i]),
      ),
    ]);
  }
}

class _DeviceTile extends StatelessWidget {
  const _DeviceTile({required this.node, required this.pid});
  final Node node;
  final String pid;

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    final p = node.peers[pid], tr = node.trusted[pid], l = node.links[pid];
    
    String status;
    int shape;
    Color color;
    PillVariant pillVariant = PillVariant.primary;
    String actionLabel = 'Pair';
    bool showAction = false;
    bool isConnected = false;
    
    if (l != null && l.ready) {
      status = 'Verified · connected';
      shape = 0;
      color = t.blue;
      isConnected = true;
    } else if (l != null) {
      status = 'Waiting for confirmation';
      shape = 1;
      color = Tk.yellow;
      pillVariant = PillVariant.warning;
      actionLabel = 'Confirm';
      showAction = true;
    } else if (tr != null) {
      status = p != null ? 'Paired · connecting' : 'Paired · offline';
      shape = 2;
      color = t.mute;
      if (p != null) {
        showAction = true;
        actionLabel = 'Connect';
      }
    } else {
      status = 'Nearby · not paired';
      shape = 3;
      color = t.mute;
      showAction = true;
      actionLabel = 'Pair';
    }
    
    return Card(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
        child: Row(children: [
          Glyph(pid, size: 48, glow: isConnected),
          const SizedBox(width: 16),
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Row(children: [
                Expanded(child: Text(l?.peerName ?? tr?.name ?? p?.name ?? pid,
                    maxLines: 1, overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700, color: t.ink))),
                if (isConnected)
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                    decoration: BoxDecoration(color: t.blueSoft, borderRadius: BorderRadius.circular(100)),
                    child: Row(mainAxisSize: MainAxisSize.min, children: [
                      Icon(Icons.verified, size: 12, color: t.blue),
                      const SizedBox(width: 4),
                      Text('Verified', style: TextStyle(fontSize: 11, fontWeight: FontWeight.w600, color: t.blue)),
                    ]),
                  ),
              ]),
              const SizedBox(height: 6),
              Row(children: [
                Marker(shape, color, size: 10, pulse: isConnected),
                const SizedBox(width: 8),
                Flexible(child: Text(status, style: TextStyle(fontSize: 12, color: t.mute, height: 1.3))),
              ]),
            ]),
          ),
          if (showAction && (l == null || !l.ready))
            Pill(actionLabel, filled: true, variant: pillVariant, onTap: () {
              if (p != null) node.connect(p, force: true);
            })
          else if (tr != null)
            PopupMenuButton<String>(
              icon: Icon(Icons.more_vert, color: t.mute, size: 20),
              onSelected: (_) => node.unpair(pid),
              itemBuilder: (_) => [PopupMenuItem(value: 'u', child: Row(children: [Icon(Icons.link_off, size: 18, color: Tk.red), SizedBox(width: 8), Text('Unpair', style: TextStyle(color: Tk.red))]))],
              shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12)),
            ),
        ]),
      ),
    );
  }
}

class BrowserCard extends StatelessWidget {
  const BrowserCard(this.node, {super.key});
  final Node node;

  void _qr(BuildContext context, String url) {
    final t = Tk.of(context);
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Open in any browser', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700)),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          SizedBox(
            width: 252,
            height: 252,
            child: Container(
              padding: const EdgeInsets.all(16),
              color: Colors.white,
              child: QrImageView(
                data: url,
                size: 220,
                backgroundColor: Colors.white,
                eyeStyle: const QrEyeStyle(eyeShape: QrEyeShape.square, color: Color(0xFF10172A)),
                dataModuleStyle: const QrDataModuleStyle(dataModuleShape: QrDataModuleShape.square, color: Color(0xFF10172A)),
              ),
            ),
          ),
          const SizedBox(height: 12),
          SelectableText(url, style: TextStyle(fontWeight: FontWeight.w700, color: t.blue)),
        ]),
        actions: [TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Done'))],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    final mute = TextStyle(fontSize: 13, color: t.mute, height: 1.4);
    final url = node.webOn && node.web.port != 0 && node.ips.isNotEmpty ? 'https://${node.ips.first}:${node.web.port}' : null;
    return Padding(
      padding: const EdgeInsets.fromLTRB(24, 16, 24, 16),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Row(children: [
          Marker(node.webOn ? 0 : 3, node.webOn ? t.blue : t.mute, size: 10),
          const SizedBox(width: 10),
          Expanded(child: Text('Browser access', style: TextStyle(fontSize: 16, fontWeight: FontWeight.w700, color: t.ink))),
          if (node.webBusy)
            const SizedBox(width: 24, height: 24, child: CircularProgressIndicator(strokeWidth: 2))
          else
            Switch(value: node.webOn, onChanged: node.setWeb),
        ]),
        const SizedBox(height: 4),
        Text(
          node.webBusy
              ? 'Creating a secure certificate. This can take a few seconds the first time.'
              : node.webOn
                  ? 'Anyone on this network can open the address below and ask to join. You approve each browser.'
                  : 'Let people on this network use LAN Share from any browser, without installing the app.',
          style: mute,
        ),
        if (node.webOn && url == null) ...[const SizedBox(height: 8), Text('Connect to Wi‑Fi to get an address.', style: mute)],
        if (url != null) ...[
          const SizedBox(height: 12),
          SelectableText(url, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700, color: t.blue)),
          const SizedBox(height: 8),
          Wrap(spacing: 8, children: [
            Pill('Show QR', onTap: () => _qr(context, url)),
            Pill('Copy', onTap: () => Clipboard.setData(ClipboardData(text: url))),
          ]),
          const SizedBox(height: 12),
          Text('Certificate fingerprint (SHA‑256)', style: mute.copyWith(fontWeight: FontWeight.w700)),
          SelectableText(node.web.fingerprint, style: TextStyle(fontSize: 11, color: t.mute, height: 1.3)),
          const SizedBox(height: 4),
          Text('The first visit shows a certificate warning because the certificate is made on this device. Compare the fingerprint in the browser’s certificate details before continuing.', style: mute.copyWith(fontSize: 12)),
        ],
        for (final s in node.web.sessions.values) ...[
          const SizedBox(height: 12),
          Row(children: [
            Glyph(s.id, size: 32),
            const SizedBox(width: 12),
            Expanded(
              child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Text(s.display, maxLines: 1, overflow: TextOverflow.ellipsis, style: TextStyle(fontWeight: FontWeight.w700, color: t.ink)),
                Text(s.sockets.isEmpty ? 'Joined · idle' : 'Joined · online', style: TextStyle(fontSize: 12, color: t.mute)),
              ]),
            ),
            TextButton(onPressed: () => node.web.revoke(s), child: const Text('Remove')),
          ]),
        ],
      ]),
    );
  }
}

// ═════════════════════════ QR pairing ═════════════════════════
class PairPage extends StatefulWidget {
  const PairPage(this.node, {super.key});
  final Node node;
  @override
  State<PairPage> createState() => _PairPageState();
}

class _PairPageState extends State<PairPage> {
  final canScan = Platform.isAndroid || Platform.isIOS;
  int mode = 0;
  late Future<String> _qr = widget.node.makeQr();
  Timer? _tick;
  StreamSubscription? _sub;
  bool _busy = false;
  bool _cameraPermissionGranted = false;
  final _qrController = ScreenshotController();

  @override
  void initState() {
    super.initState();
    _checkCameraPermission();
    _tick = Timer.periodic(const Duration(seconds: 1), (_) {
      final e = widget.node.qrExpiry;
      if (mode == 0 && e != null && DateTime.now().isAfter(e)) _qr = widget.node.makeQr();
      if (mounted) setState(() {});
    });
    _sub = widget.node.paired.stream.listen((_) {
      if (mounted) Navigator.pop(context);
    });
  }

  @override
  void dispose() {
    _tick?.cancel();
    _sub?.cancel();
    widget.node.endQr();
    super.dispose();
  }

  Future<void> _checkCameraPermission() async {
    if (!canScan) {
      _cameraPermissionGranted = true;
      return;
    }
    final status = await Permission.camera.status;
    if (status.isGranted) {
      _cameraPermissionGranted = true;
    } else if (status.isDenied) {
      final result = await Permission.camera.request();
      _cameraPermissionGranted = result.isGranted;
    } else if (status.isPermanentlyDenied) {
      _cameraPermissionGranted = false;
    }
    if (mounted) setState(() {});
  }

  String _left() {
    final s = widget.node.qrExpiry?.difference(DateTime.now()).inSeconds ?? 0;
    return '${s ~/ 60}:${(s % 60).toString().padLeft(2, '0')}';
  }

  Future<void> _onScan(BarcodeCapture cap) async {
    if (_busy) return;
    for (final b in cap.barcodes) {
      final v = b.rawValue;
      if (v != null && v.startsWith('LANSHARE1:')) {
        _busy = true;
        try {
          final err = await widget.node.pairFromQr(v);
          if (!mounted) return;
          if (err != null) {
            ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(err)));
            _busy = false;
          } else {
            widget.node.alerts.add('Pairing…');
            Navigator.pop(context);
          }
        } catch (e) {
          if (!mounted) return;
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Scan failed: $e')));
          _busy = false;
        }
        return;
      }
    }
  }

  Future<void> _shareQrCode(String qrData) async {
    try {
      final image = await _qrController.capture(delay: const Duration(milliseconds: 100));
      if (image == null) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Failed to capture QR code')));
        return;
      }
      final tempDir = await getTemporaryDirectory();
      final file = File('${tempDir.path}/lan_share_qr.png');
      await file.writeAsBytes(image);
      await Share.shareXFiles([XFile(file.path)], text: 'LAN Share pairing code');
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Share failed: $e')));
    }
  }

  Future<void> _saveQrCode(String qrData) async {
    try {
      final image = await _qrController.capture(delay: const Duration(milliseconds: 100));
      if (image == null) {
        if (!mounted) return;
        ScaffoldMessenger.of(context).showSnackBar(const SnackBar(content: Text('Failed to capture QR code')));
        return;
      }
      final dir = Platform.isAndroid ? (await getExternalStorageDirectory())! : (await getDownloadsDirectory())!;
      final file = File('${dir.path}${Platform.pathSeparator}lan_share_qr_${DateTime.now().millisecondsSinceEpoch}.png');
      await file.writeAsBytes(image);
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Saved to ${file.path}')));
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Save failed: $e')));
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    return Scaffold(
      appBar: AppBar(
        backgroundColor: t.ground,
        title: const Text('Pair a device', style: TextStyle(fontWeight: FontWeight.w800)),
        actions: [
          if (mode == 0)
            FutureBuilder<String>(
              future: _qr,
              builder: (c, s) => s.hasData
                  ? PopupMenuButton<String>(
                      icon: Icon(Icons.more_vert, color: t.ink),
                      onSelected: (v) {
                        if (v == 'share') _shareQrCode(s.data!);
                        if (v == 'save') _saveQrCode(s.data!);
                      },
                      itemBuilder: (_) => const [
                        PopupMenuItem(value: 'share', child: Row(children: [Icon(Icons.share, size: 20), SizedBox(width: 8), Text('Share QR code')])),
                        PopupMenuItem(value: 'save', child: Row(children: [Icon(Icons.save_alt, size: 20), SizedBox(width: 8), Text('Save as image')])),
                      ],
                    )
                  : const SizedBox(),
            ),
        ],
      ),
      body: Column(children: [
        if (canScan)
          Padding(
            padding: const EdgeInsets.fromLTRB(24, 8, 24, 16),
            child: SegmentedButton<int>(
              showSelectedIcon: false,
              segments: const [
                ButtonSegment(value: 0, label: Text('My code'), icon: Icon(Icons.qr_code_2)),
                ButtonSegment(value: 1, label: Text('Scan'), icon: Icon(Icons.qr_code_scanner)),
              ],
              selected: {mode},
              onSelectionChanged: (s) => setState(() => mode = s.first),
            ),
          ),
        Expanded(child: mode == 0 ? _show(t) : _scan(t)),
      ]),
    );
  }

  Widget _show(Tk t) => Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Screenshot(
              controller: _qrController,
              child: Container(
                padding: const EdgeInsets.all(20),
                decoration: BoxDecoration(color: Colors.white, borderRadius: BorderRadius.circular(8), border: Border.all(color: t.line)),
                child: FutureBuilder<String>(
                  future: _qr,
                  builder: (c, s) => s.hasData
                      ? QrImageView(
                          data: s.data!,
                          size: 240,
                          backgroundColor: Colors.white,
                          eyeStyle: const QrEyeStyle(eyeShape: QrEyeShape.square, color: Color(0xFF10172A)),
                          dataModuleStyle: const QrDataModuleStyle(dataModuleShape: QrDataModuleShape.square, color: Color(0xFF10172A)),
                        )
                      : const SizedBox(width: 240, height: 240),
                ),
              ),
            ),
            const SizedBox(height: 24),
            Text('Scan this with the other device', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700, color: t.ink)),
            const SizedBox(height: 8),
            Text('One-time code · expires in ${_left()}', style: TextStyle(color: t.mute)),
            const SizedBox(height: 16),
            ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 340),
              child: Text(
                canScan
                    ? 'No camera on the other device? Tap Pair next to it in the device list and compare the 6-digit codes.'
                    : 'Open Scan on a phone with LAN Share. Pairing two computers? Tap Pair next to the device and compare the 6-digit codes.',
                textAlign: TextAlign.center,
                style: TextStyle(color: t.mute, height: 1.4),
              ),
            ),
            const SizedBox(height: 16),
            Wrap(spacing: 8, children: [
              Pill('Share QR', icon: Icons.share, onTap: () {
                _qr.then((data) => _shareQrCode(data));
              }),
              Pill('Save Image', icon: Icons.save_alt, onTap: () {
                _qr.then((data) => _saveQrCode(data));
              }),
            ]),
          ]),
        ),
      );

  Widget _scan(Tk t) {
    if (!_cameraPermissionGranted) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            Icon(Icons.camera_alt, size: 64, color: t.mute),
            const SizedBox(height: 16),
            Text('Camera permission required', style: TextStyle(fontSize: 18, fontWeight: FontWeight.w700, color: t.ink)),
            const SizedBox(height: 8),
            Text('Please grant camera permission in settings to scan QR codes.', textAlign: TextAlign.center, style: TextStyle(color: t.mute)),
            const SizedBox(height: 16),
            Pill('Open Settings', filled: true, onTap: () => openAppSettings()),
            const SizedBox(height: 8),
            Pill('Retry', onTap: _checkCameraPermission),
          ]),
        ),
      );
    }
    return Stack(children: [
      Positioned.fill(child: MobileScanner(onDetect: _onScan)),
      Positioned.fill(child: CustomPaint(painter: _FramePainter())),
      const Positioned(
        left: 24, right: 24, bottom: 32,
        child: Text('Point the camera at the code shown on the other device',
            textAlign: TextAlign.center, style: TextStyle(color: Colors.white, fontWeight: FontWeight.w600)),
      ),
    ]);
  }
}

class _FramePainter extends CustomPainter {
  @override
  void paint(Canvas c, Size s) {
    final side = min(s.width, s.height) * .64;
    final r = Rect.fromCenter(center: s.center(Offset.zero), width: side, height: side);
    final p = Paint()
      ..color = Colors.white
      ..strokeWidth = 4
      ..style = PaintingStyle.stroke;
    final l = side * .18;
    for (final k in [
      [r.topLeft, const Offset(1, 0), const Offset(0, 1)],
      [r.topRight, const Offset(-1, 0), const Offset(0, 1)],
      [r.bottomLeft, const Offset(1, 0), const Offset(0, -1)],
      [r.bottomRight, const Offset(-1, 0), const Offset(0, -1)],
    ]) {
      final o = k[0] as Offset, a = k[1] as Offset, b = k[2] as Offset;
      c.drawLine(o, o + a * l, p);
      c.drawLine(o, o + b * l, p);
    }
  }

  @override
  bool shouldRepaint(_) => false;
}

// ═════════════════════════ feed ═════════════════════════
class FeedPanel extends StatefulWidget {
  const FeedPanel(this.node, {super.key});
  final Node node;
  @override
  State<FeedPanel> createState() => _FeedPanelState();
}

class _FeedPanelState extends State<FeedPanel> {
  final _c = TextEditingController();

  void _send() {
    widget.node.post(_c.text);
    _c.clear();
  }

  Future<void> _attach() async {
    final r = await FilePicker.platform.pickFiles(allowMultiple: true);
    if (r == null) return;
    for (final f in r.files) {
      if (f.path != null) widget.node.sendFile(f.path!, f.name);
    }
  }

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    final node = widget.node;
    final items = node.feed;
    final n = node.connected;
    return Column(children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(24, 20, 24, 16),
        child: Row(children: [
          const Wordmark(),
          const Spacer(),
          Marker(n > 0 ? 0 : 3, n > 0 ? t.blue : t.mute, size: 10),
          const SizedBox(width: 8),
          Text(n > 0 ? '$n verified' : 'No verified devices', style: TextStyle(fontSize: 13, fontWeight: FontWeight.w600, color: t.mute)),
        ]),
      ),
      Divider(height: 1, color: t.line),
      Expanded(
        child: items.isEmpty
            ? const Empty('Nothing shared yet', 'Text and files you send appear on every verified device, labelled with where they came from.')
            : ListView.builder(
                reverse: true,
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
                itemCount: items.length,
                itemBuilder: (c, i) {
                  final m = items[items.length - 1 - i];
                  return Bubble(m, key: ValueKey(m.id));
                },
              ),
      ),
      Container(
        decoration: BoxDecoration(color: t.panel, border: Border(top: BorderSide(color: t.line))),
        padding: const EdgeInsets.fromLTRB(12, 10, 12, 10),
        child: Row(crossAxisAlignment: CrossAxisAlignment.end, children: [
          IconButton(
            onPressed: _attach,
            tooltip: 'Send files',
            icon: Icon(Icons.add, color: t.blue),
            style: IconButton.styleFrom(side: BorderSide(color: t.line, width: 1.5), minimumSize: const Size(44, 44)),
          ),
          const SizedBox(width: 8),
          Expanded(
            child: CallbackShortcuts(
              bindings: {const SingleActivator(LogicalKeyboardKey.enter, control: true): _send},
              child: TextField(
                controller: _c,
                minLines: 1,
                maxLines: 6,
                textCapitalization: TextCapitalization.sentences,
                style: TextStyle(color: t.ink),
                decoration: InputDecoration(
                  hintText: 'Share text',
                  hintStyle: TextStyle(color: t.mute),
                  filled: true,
                  fillColor: t.ground,
                  isDense: true,
                  border: OutlineInputBorder(borderRadius: BorderRadius.circular(22), borderSide: BorderSide.none),
                  contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 13),
                ),
              ),
            ),
          ),
          const SizedBox(width: 8),
          IconButton.filled(
            onPressed: _send,
            tooltip: 'Send (Ctrl+Enter)',
            icon: const Icon(Icons.arrow_upward),
            style: IconButton.styleFrom(backgroundColor: t.blue, foregroundColor: t.onBlue, minimumSize: const Size(44, 44)),
          ),
        ]),
      ),
    ]);
  }
}

class Bubble extends StatelessWidget {
  const Bubble(this.m, {super.key});
  final Msg m;

  String _time(int ts) {
    final d = DateTime.fromMillisecondsSinceEpoch(ts);
    return '${d.hour.toString().padLeft(2, '0')}:${d.minute.toString().padLeft(2, '0')}';
  }

  @override
  Widget build(BuildContext context) {
    final t = Tk.of(context);
    final mine = m.mine;
    final fg = mine ? t.onBlue : t.ink;
    final sub = mine ? t.onBlue.withOpacity(.75) : t.mute;
    const r = Radius.circular(18), sq = Radius.circular(4);
    return Align(
      alignment: mine ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: min(560, MediaQuery.sizeOf(context).width * .86)),
        child: Container(
          margin: const EdgeInsets.symmetric(vertical: 4),
          padding: const EdgeInsets.fromLTRB(14, 10, 10, 10),
          decoration: BoxDecoration(
            color: mine ? t.blue : t.panel,
            border: mine ? null : Border.all(color: t.line),
            borderRadius: BorderRadius.only(
              topLeft: r, topRight: r, bottomLeft: mine ? r : sq, bottomRight: mine ? sq : r),
          ),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(mainAxisSize: MainAxisSize.min, children: [
              Glyph(m.fromId, size: 18),
              const SizedBox(width: 8),
              Flexible(
                child: Text(mine ? 'You' : m.fromName,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(fontSize: 12, fontWeight: FontWeight.w700, color: sub)),
              ),
              const SizedBox(width: 8),
              Text(_time(m.ts), style: TextStyle(fontSize: 12, color: sub)),
            ]),
            const SizedBox(height: 8),
            if (m.kind == 'file')
              _FileBody(m, fg, sub)
            else
              Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Flexible(child: SelectableText(m.text, style: TextStyle(fontSize: 15, height: 1.4, color: fg))),
                InkResponse(
                  onTap: () => Clipboard.setData(ClipboardData(text: m.text)),
                  radius: 16,
                  child: Padding(padding: const EdgeInsets.fromLTRB(8, 2, 2, 2), child: Icon(Icons.copy, size: 16, color: sub)),
                ),
              ]),
          ]),
        ),
      ),
    );
  }
}

class _FileBody extends StatelessWidget {
  const _FileBody(this.m, this.fg, this.sub);
  final Msg m;
  final Color fg, sub;

  @override
  Widget build(BuildContext context) {
    final name = m.fileName ?? 'file';
    final ext = name.contains('.') ? name.split('.').last.toUpperCase() : 'FILE';
    return ValueListenableBuilder<String>(
      valueListenable: m.status,
      builder: (c, st, _) => ValueListenableBuilder<double>(
        valueListenable: m.progress,
        builder: (c, p, _) {
          final busy = st == 'sending' || st == 'receiving';
          final label = switch (st) {
            'sending' => 'Sending ${(p * 100).round()}% · ${fmtSize(m.size)}',
            'receiving' => 'Receiving ${(p * 100).round()}% · ${fmtSize(m.size)}',
            'failed' => 'Failed · ${fmtSize(m.size)}',
            'missing' => 'File moved or deleted',
            _ => '${fmtSize(m.size)} · ${m.mine ? 'Sent' : 'Saved'}',
          };
          return Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Container(
                width: 44, height: 44, alignment: Alignment.center,
                decoration: BoxDecoration(color: fg.withOpacity(.14), borderRadius: BorderRadius.circular(6)),
                child: Text(ext.length > 4 ? ext.substring(0, 4) : ext,
                    style: TextStyle(fontSize: 11, fontWeight: FontWeight.w800, color: fg)),
              ),
              const SizedBox(width: 12),
              Flexible(
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text(name, maxLines: 2, overflow: TextOverflow.ellipsis, style: TextStyle(fontWeight: FontWeight.w700, color: fg)),
                  const SizedBox(height: 2),
                  Text(label, style: TextStyle(fontSize: 12, color: sub)),
                ]),
              ),
            ]),
            if (busy) ...[
              const SizedBox(height: 10),
              Stack(children: [
                Container(height: 4, color: fg.withOpacity(.18)),
                FractionallySizedBox(widthFactor: p.clamp(0.0, 1.0), child: Container(height: 4, color: fg)),
              ]),
            ],
            if (st == 'done' && m.path != null) ...[
              const SizedBox(height: 8),
              Wrap(spacing: 4, children: [
                TextButton(
                  style: TextButton.styleFrom(foregroundColor: fg, visualDensity: VisualDensity.compact),
                  onPressed: () => OpenFilex.open(m.path!),
                  child: const Text('Open'),
                ),
                TextButton(
                  style: TextButton.styleFrom(foregroundColor: fg, visualDensity: VisualDensity.compact),
                  onPressed: () => Clipboard.setData(ClipboardData(text: m.path!)),
                  child: const Text('Copy path'),
                ),
              ]),
            ],
          ]);
        },
      ),
    );
  }
}
