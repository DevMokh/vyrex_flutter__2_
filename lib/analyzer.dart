import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'package:crypto/crypto.dart';

class Finding {
  final String id, sev, title, why;
  final List<String> ev;
  Finding(this.id, this.sev, this.title, this.why, [this.ev = const []]);
}

class Report {
  String? pkg, vn, error;
  int? minSdk, tgtSdk;
  int size = 0, score = 0, dexCount = 0;
  String sha256 = '', sha1 = '', cls = '';
  bool v1 = false, v2 = false, partial = false;
  List<String> perms = [], urls = [], ips = [];
  List<Finding> findings = [];
}

const weights = {'info': 0, 'low': 4, 'med': 12, 'high': 30};
const _ids = {0x01010003: 'name', 0x01010010: 'exported', 0x01010006: 'permission', 0x0101000f: 'debuggable', 0x0101020c: 'minSdkVersion', 0x01010270: 'targetSdkVersion', 0x0101021c: 'versionName'};
const sensitive = {'READ_SMS', 'RECEIVE_SMS', 'SEND_SMS', 'READ_CONTACTS', 'READ_CALL_LOG', 'RECORD_AUDIO', 'CAMERA', 'ACCESS_FINE_LOCATION', 'READ_PHONE_STATE', 'SYSTEM_ALERT_WINDOW', 'REQUEST_INSTALL_PACKAGES', 'MANAGE_EXTERNAL_STORAGE'};

int _u16(ByteData d, int o) => d.getUint16(o, Endian.little);
int _u32(ByteData d, int o) => d.getUint32(o, Endian.little);

class _Cap extends ByteConversionSinkBase {
  final int lim;
  int n = 0;
  final out = BytesBuilder();
  _Cap(this.lim);
  @override
  void add(List<int> c) {
    n += c.length;
    if (n > lim) throw Exception('حجم فك الضغط يتجاوز المعلن (احتمال ZIP bomb)');
    out.add(c);
  }

  @override
  void close() {}
}

Uint8List _inflate(Uint8List raw, int lim) {
  final s = _Cap(lim);
  final c = const ZLibDecoder(raw: true).startChunkedConversion(s);
  for (var i = 0; i < raw.length; i += 65536) {
    c.add(Uint8List.sublistView(raw, i, i + 65536 > raw.length ? raw.length : i + 65536));
  }
  c.close();
  return s.out.takeBytes();
}

class _E {
  final String name;
  final int m, cs, us, lo;
  _E(this.name, this.m, this.cs, this.us, this.lo);
}

(List<_E>, int) _zip(Uint8List b) {
  final d = ByteData.sublistView(b);
  var e = -1;
  for (var i = b.length - 22; i >= 0 && i >= b.length - 65557; i--) {
    if (_u32(d, i) == 0x06054b50) { e = i; break; }
  }
  if (e < 0) throw Exception('الملف ليس APK/ZIP صالحاً');
  final n = _u16(d, e + 10), cdo = _u32(d, e + 16);
  if (n > 20000) throw Exception('عدد ملفات الأرشيف أكبر من الحد المسموح');
  var p = cdo;
  final r = <_E>[];
  for (var i = 0; i < n; i++) {
    if (p + 46 > b.length || _u32(d, p) != 0x02014b50) throw Exception('الدليل المركزي تالف');
    final nl = _u16(d, p + 28), xl = _u16(d, p + 30), cl = _u16(d, p + 32);
    r.add(_E(utf8.decode(b.sublist(p + 46, p + 46 + nl), allowMalformed: true), _u16(d, p + 10), _u32(d, p + 20), _u32(d, p + 24), _u32(d, p + 42)));
    p += 46 + nl + xl + cl;
  }
  return (r, cdo);
}

Uint8List _get(Uint8List b, _E e) {
  if (e.us > 80000000) throw Exception('${e.name} أكبر من حد فك الضغط');
  final d = ByteData.sublistView(b), o = e.lo;
  if (_u32(d, o) != 0x04034b50) throw Exception('رأس محلي تالف');
  final s = o + 30 + _u16(d, o + 26) + _u16(d, o + 28);
  final raw = Uint8List.sublistView(b, s, s + e.cs);
  if (e.m == 0) return raw;
  if (e.m != 8) throw Exception('طريقة ضغط غير مدعومة');
  return _inflate(raw, e.us + 1024);
}

List<(String, Map<String, Object?>)> _axml(Uint8List b) {
  final d = ByteData.sublistView(b);
  if (_u16(d, 0) != 3) throw Exception('AndroidManifest ليس بصيغة AXML');
  var p = _u16(d, 2);
  final S = <String>[], R = <int>[], out = <(String, Map<String, Object?>)>[];
  while (p + 8 <= b.length) {
    final t = _u16(d, p), hs = _u16(d, p + 2), sz = _u32(d, p + 4);
    if (sz < 8) break;
    if (t == 1) {
      final cnt = _u32(d, p + 8), u8 = _u32(d, p + 16) & 256, ss = _u32(d, p + 20);
      for (var i = 0; i < cnt; i++) {
        var o = p + ss + _u32(d, p + hs + 4 * i);
        if (u8 != 0) {
          final a = b[o++];
          if ((a & 128) != 0) o++;
          var l = b[o++];
          if ((l & 128) != 0) l = ((l & 127) << 8) | b[o++];
          S.add(utf8.decode(b.sublist(o, o + l), allowMalformed: true));
        } else {
          var l = _u16(d, o);
          o += 2;
          if ((l & 32768) != 0) { l = ((l & 32767) << 16) | _u16(d, o); o += 2; }
          S.add(String.fromCharCodes([for (var k = 0; k < l; k++) _u16(d, o + 2 * k)]));
        }
      }
    } else if (t == 0x180) {
      for (var i = 0; i < (sz - hs) ~/ 4; i++) { R.add(_u32(d, p + hs + 4 * i)); }
    } else if (t == 0x102) {
      final tag = S[_u32(d, p + 20)], n = _u16(d, p + 28);
      final at = <String, Object?>{};
      for (var i = 0; i < n; i++) {
        final a = p + 36 + 20 * i, ni = _u32(d, a + 4);
        final key = (ni < R.length ? _ids[R[ni]] : null) ?? S[ni];
        final ty = b[a + 15], da = _u32(d, a + 16);
        at[key] = ty == 3 ? S[_u32(d, a + 8)] : ty == 18 ? da != 0 : da;
      }
      out.add((tag, at));
    }
    p += sz;
  }
  return out;
}

List<String> _dex(Uint8List b) {
  final d = ByteData.sublistView(b);
  if (_u32(d, 0) != 0x0a786564) throw Exception('ملف DEX غير صالح');
  final n = _u32(d, 56) > 400000 ? 400000 : _u32(d, 56), o = _u32(d, 60);
  final r = <String>[];
  for (var i = 0; i < n; i++) {
    var p = _u32(d, o + 4 * i);
    if (p >= b.length) continue;
    while (p < b.length && (b[p++] & 128) != 0) {}
    var e = p;
    while (e < b.length && b[e] != 0) { e++; }
    if (e - p < 400) r.add(utf8.decode(b.sublist(p, e), allowMalformed: true));
  }
  return r;
}

final _skip = RegExp(r'schemas\.android\.com|w3\.org|xmlpull\.org|apache\.org|ns\.adobe\.com|java\.sun\.com|developer\.android\.com|example\.com|localhost');

Future<Report> analyze(String path) async {
  final r = Report();
  try {
    final f = File(path);
    r.size = await f.length();
    if (r.size > 150000000) throw Exception('الملف أكبر من 150 ميجابايت');
    final b = await f.readAsBytes();
    if (b.length < 4 || b[0] != 0x50 || b[1] != 0x4B) throw Exception('الملف ليس APK/ZIP');
    r.sha256 = sha256.convert(b).toString();
    r.sha1 = sha1.convert(b).toString();
    final (ents, cdo) = _zip(b);
    final names = ents.map((e) => e.name).toList(), an = <String>[];
    for (final e in ents) {
      if (RegExp(r'(^|[/\\])\.\.([/\\]|$)|^[/\\]').hasMatch(e.name)) an.add('مسار مريب: ${e.name}');
      if (e.us > 1000000 && e.cs > 0 && e.us / e.cs > 300) an.add('نسبة ضغط عالية في ${e.name}');
    }
    final mf = ents.where((e) => e.name == 'AndroidManifest.xml');
    if (mf.isEmpty) throw Exception('لا يوجد AndroidManifest.xml، الملف ليس APK');
    final perms = <String>[], cp = <String>{}, exp = <String>[];
    var app = <String, Object?>{};
    for (final (tag, a) in _axml(_get(b, mf.first))) {
      if (tag == 'manifest') { r.pkg = a['package'] as String?; r.vn = a['versionName'] as String?; }
      else if (tag == 'uses-sdk') { r.minSdk = a['minSdkVersion'] as int?; r.tgtSdk = a['targetSdkVersion'] as int?; }
      else if (tag.startsWith('uses-permission') && a['name'] != null) { perms.add(a['name'] as String); }
      else if (tag == 'application') { app = a; }
      else if (const ['activity', 'activity-alias', 'service', 'receiver', 'provider'].contains(tag)) {
        final p = a['permission'] as String?;
        if (p != null) cp.add(p);
        if (a['exported'] == true && p == null) exp.add('$tag: ${a['name']}');
      }
    }
    r.perms = perms;
    var strs = <String>[];
    String? derr;
    for (final e in ents.where((e) => RegExp(r'^classes\d*\.dex$').hasMatch(e.name))) {
      try { strs += _dex(_get(b, e)); r.dexCount++; } catch (x) { derr = x.toString(); }
    }
    r.partial = r.dexCount == 0 || derr != null;
    r.v1 = names.any((n) => RegExp(r'^META-INF/[^/]+\.(RSA|DSA|EC)$', caseSensitive: false).hasMatch(n));
    r.v2 = cdo >= 16 && latin1.decode(b.sublist(cdo - 16, cdo)) == 'APK Sig Block 42';
    final us = <String>{}, ips = <String>{};
    for (final s in strs) {
      for (final m in RegExp(r'https?://[^\s"<>\\]{4,200}').allMatches(s)) { if (!_skip.hasMatch(m[0]!)) us.add(m[0]!); }
      if (RegExp(r'^\d{1,3}(\.\d{1,3}){3}$').hasMatch(s) && !RegExp(r'^(0|127)\.').hasMatch(s)) ips.add(s);
    }
    for (final u in us) {
      final h = RegExp(r'^https?://(\d+(\.\d+){3})').firstMatch(u)?[1];
      if (h != null) ips.add(h);
    }
    r.urls = us.toList();
    r.ips = ips.toList();
    final P = perms.map((p) => p.split('.').last).toSet(), H = strs.toSet();
    final F = <Finding>[];
    bool h(String x) => P.contains(x);
    void add(String id, String s, String t, String w, [List<String> ev = const []]) => F.add(Finding(id, s, t, w, ev));
    final dcl = H.contains('Ldalvik/system/DexClassLoader;') || H.contains('Ldalvik/system/InMemoryDexClassLoader;');
    final a11y = cp.contains('android.permission.BIND_ACCESSIBILITY_SERVICE'), sms = h('READ_SMS') || h('RECEIVE_SMS'), ovl = h('SYSTEM_ALERT_WINDOW');
    if (an.isNotEmpty) add('zip', 'high', 'بنية أرشيف مريبة', 'مسارات أو نسب ضغط غير طبيعية قد تُستخدم لإرباك أدوات الفحص.', an);
    if (!r.v1 && !r.v2) add('unsigned', 'med', 'التطبيق غير موقّع', 'لا يوجد توقيع v1 ولا v2، وهذا شائع في الملفات المعدّلة.');
    if (a11y && ovl && sms) add('banker', 'high', 'نمط يشبه البرمجيات المصرفية الخبيثة', 'خدمة إمكانية وصول + رسم فوق التطبيقات + قراءة الرسائل نمط متكرر في أحصنة طروادة المصرفية، وقد يظهر نادراً في تطبيقات مساعدة مشروعة.', ['BIND_ACCESSIBILITY_SERVICE', 'SYSTEM_ALERT_WINDOW', h('READ_SMS') ? 'READ_SMS' : 'RECEIVE_SMS']);
    if (h('REQUEST_INSTALL_PACKAGES') && dcl) { add('dropper', 'high', 'مؤشرات تحميل وتثبيت حمولة', 'صلاحية تثبيت حزم مع محمّل DEX ديناميكي، نمط شائع في الـ droppers.', ['REQUEST_INSTALL_PACKAGES', 'DexClassLoader']); }
    else if (dcl) { add('dcl', 'low', 'تحميل كود ديناميكي', 'يستخدمه كثير من التطبيقات الشرعية لكنه يخفي الكود عن الفحص الثابت.', ['DexClassLoader']); }
    if (a11y && !(ovl && sms)) add('a11y', 'med', 'خدمة إمكانية وصول', 'تقرأ الشاشة وتتفاعل معها: شرعية في التطبيقات المساعدة وتُساء في البرمجيات الخبيثة.', ['BIND_ACCESSIBILITY_SERVICE']);
    if (ovl && !(a11y && sms)) add('overlay', 'low', 'الرسم فوق التطبيقات الأخرى', 'تُستخدم في الفقاعات الشرعية وفي هجمات تغطية الشاشة.', ['SYSTEM_ALERT_WINDOW']);
    if (sms && !(a11y && ovl)) add('smsperm', 'med', 'صلاحية قراءة الرسائل', 'تقرأ الرسائل ومنها رموز التحقق. الصلاحية وحدها ليست دليلاً على سوء النية.');
    if (h('SEND_SMS') && H.contains('sendTextMessage')) add('sendsms', 'med', 'قدرة على إرسال SMS', 'صلاحية الإرسال مع استدعاء sendTextMessage، مرتبطة باحتيال الرسائل المدفوعة وشرعية في تطبيقات المراسلة.', ['SEND_SMS', 'sendTextMessage']);
    if (cp.contains('android.permission.BIND_DEVICE_ADMIN')) add('admin', 'med', 'إدارة الجهاز (Device Admin)', 'تستطيع قفل الجهاز أو مسحه وتُستخدم في برامج الفدية.');
    if (cp.contains('android.permission.BIND_NOTIFICATION_LISTENER_SERVICE')) add('notif', 'med', 'الاستماع للإشعارات', 'تقرأ كل الإشعارات ومنها رموز التحقق.');
    if (H.contains('Ljava/lang/Runtime;') && H.contains('exec')) add('exec', 'low', 'تنفيذ أوامر نظام', 'مراجع Runtime.exec في الكود ولا تثبت أنها تُنفَّذ فعلاً.', ['Runtime.exec']);
    if (app['debuggable'] == true) add('debug', 'med', 'التطبيق قابل للتنقيح', 'يسمح بالتحكم في التطبيق وقراءة بياناته، ولا يجب أن يكون في نسخة الإنتاج.');
    if (exp.isNotEmpty) add('exp', 'low', 'مكونات مكشوفة بدون صلاحية', 'يمكن لأي تطبيق استدعاؤها، تحقق أنها مقصودة.', exp.take(15).toList());
    if (r.tgtSdk != null && r.tgtSdk! < 28) add('sdk', 'low', 'يستهدف إصدار أندرويد قديماً', 'يتجاوز عدداً من حمايات النظام الحديثة.', ['targetSdk=${r.tgtSdk}']);
    final emb = names.where((n) => RegExp(r'^(assets|res/raw)/.*\.(apk|dex|jar|so|elf|sh|bin)$', caseSensitive: false).hasMatch(n)).take(10).toList();
    if (emb.isNotEmpty) add('emb', 'med', 'ملفات قابلة للتنفيذ داخل الموارد', 'قد تعني حمولة مخفية، وقد تكون مكتبة شرعية مضمّنة.', emb);
    if (r.ips.isNotEmpty) add('ipurl', 'low', 'عناوين IP مباشرة', 'الخوادم الشرعية غالباً تستخدم أسماء نطاقات.', r.ips.take(10).toList());
    const order = {'high': 0, 'med': 1, 'low': 2, 'info': 3};
    F.sort((a, c) => order[a.sev]!.compareTo(order[c.sev]!));
    r.findings = F;
    r.score = F.fold<int>(0, (a, x) => a + weights[x.sev]!).clamp(0, 100).toInt();
    r.cls = (r.partial && r.score < 30) ? 'غير حاسم (التحليل ناقص)' : r.score >= 55 ? 'عالي الخطورة' : r.score >= 30 ? 'مشبوه' : r.score >= 10 ? 'منخفض الخطورة' : 'لا توجد مؤشرات مهمة';
  } catch (e) {
    r.error = e.toString().replaceFirst('Exception: ', '');
    r.cls = 'غير حاسم';
  }
  return r;
}
