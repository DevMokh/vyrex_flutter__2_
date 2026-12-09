import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';
import 'analyzer.dart';

void main() => runApp(const VyrexApp());

class VyrexApp extends StatelessWidget {
  const VyrexApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'VYREX',
        debugShowCheckedModeBanner: false,
        theme: ThemeData(useMaterial3: true, brightness: Brightness.dark, colorSchemeSeed: const Color(0xFF6366F6), scaffoldBackgroundColor: const Color(0xFF0B1020)),
        builder: (c, w) => Directionality(textDirection: TextDirection.rtl, child: w!),
        home: const Home(),
      );
}

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  Report? r;
  bool busy = false;
  String name = '';

  Future<void> pick() async {
    final res = await FilePicker.platform.pickFiles(type: FileType.any);
    final p = res?.files.single.path;
    if (p == null) return;
    setState(() { busy = true; name = res!.files.single.name; r = null; });
    final rep = await analyze(p);
    setState(() { busy = false; r = rep; });
  }

  Color sevColor(String s) => {'high': const Color(0xFFF0505C), 'med': const Color(0xFFF59E0B), 'low': const Color(0xFF22D3EE)}[s] ?? Colors.grey;
  String sevName(String s) => {'high': 'عالٍ', 'med': 'متوسط', 'low': 'منخفض', 'info': 'معلومة'}[s]!;

  @override
  Widget build(BuildContext context) {
    final rep = r;
    return Scaffold(
      appBar: AppBar(title: const Text('VYREX', style: TextStyle(letterSpacing: 3, fontWeight: FontWeight.bold)), backgroundColor: Colors.transparent),
      body: SafeArea(
        child: ListView(padding: const EdgeInsets.all(16), children: [
          const Text('فحص ثابت لملفات APK داخل جهازك، بدون رفع وبدون تشغيل التطبيق.', style: TextStyle(color: Colors.white70)),
          const SizedBox(height: 12),
          FilledButton.icon(onPressed: busy ? null : pick, icon: const Icon(Icons.shield_outlined), label: Padding(padding: const EdgeInsets.all(12), child: Text(busy ? 'جاري فحص $name ...' : 'اختر ملف APK'))),
          if (busy) const Padding(padding: EdgeInsets.all(16), child: LinearProgressIndicator()),
          if (rep != null) ..._result(rep),
          const SizedBox(height: 16),
          const Text('تنبيه: لا يستبدل مضاد فيروسات؛ عدم وجود مؤشرات لا يعني أن التطبيق آمن، ووجود مؤشر لا يعني أنه خبيث.', style: TextStyle(color: Colors.white54, fontSize: 12)),
        ]),
      ),
    );
  }

  List<Widget> _result(Report r) {
    if (r.error != null) {
      return [Card(child: ListTile(title: const Text('غير حاسم: تعذّر الفحص'), subtitle: Text('${r.error}\nفشل الفحص لا يعني أن الملف نظيف.')))];
    }
    final col = r.score >= 55 ? const Color(0xFFF0505C) : r.score >= 30 ? const Color(0xFFF59E0B) : r.score >= 10 ? const Color(0xFF22D3EE) : const Color(0xFF10B981);
    Future<void> open(String u) => launchUrl(Uri.parse(u), mode: LaunchMode.externalApplication);
    return [
      Card(child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text(r.cls, style: TextStyle(fontSize: 22, fontWeight: FontWeight.bold, color: col)),
        const SizedBox(height: 8),
        LinearProgressIndicator(value: r.score / 100, color: col, minHeight: 8),
        Text('درجة المخاطر ${r.score}/100', style: const TextStyle(color: Colors.white54, fontSize: 12)),
      ]))),
      Card(child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('الحزمة: ${r.pkg ?? '-'}'),
        Text('الإصدار: ${r.vn ?? '-'}  |  SDK: ${r.minSdk ?? '-'}/${r.tgtSdk ?? '-'}'),
        Text('التوقيع: v1 ${r.v1 ? 'نعم' : 'لا'} | v2 ${r.v2 ? 'نعم' : 'لا'}'),
        const SizedBox(height: 8),
        SelectableText('SHA-256\n${r.sha256}', textDirection: TextDirection.ltr, style: const TextStyle(fontSize: 12)),
        Row(children: [
          TextButton(onPressed: () => open('https://www.virustotal.com/gui/file/${r.sha256}'), child: const Text('VirusTotal')),
          TextButton(onPressed: () => open('https://bazaar.abuse.ch/sample/${r.sha256}/'), child: const Text('MalwareBazaar')),
        ]),
        const Text('الروابط ترسل الهاش فقط وبضغطتك أنت.', style: TextStyle(color: Colors.white54, fontSize: 12)),
      ]))),
      Card(child: Column(children: [
        ListTile(title: Text('النتائج (${r.findings.length})')),
        for (final f in r.findings)
          ExpansionTile(
            leading: Icon(Icons.circle, size: 12, color: sevColor(f.sev)),
            title: Text(f.title),
            subtitle: Text(sevName(f.sev)),
            childrenPadding: const EdgeInsets.all(16),
            expandedCrossAxisAlignment: CrossAxisAlignment.start,
            children: [Text(f.why), const SizedBox(height: 8), Wrap(spacing: 4, children: [for (final e in f.ev) Chip(label: Text(e, style: const TextStyle(fontSize: 11)))])],
          ),
        if (r.findings.isEmpty) const ListTile(title: Text('لم تُرصد مؤشرات ضمن نطاق الفحص.')),
      ])),
      Card(child: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('نطاق التحليل: Manifest ✅، DEX (${r.dexCount}) ${r.partial ? '⚠️' : '✅'}، native ⚠️ لم تُحلَّل، التشغيل الديناميكي ⚠️ غير متاح.'),
        const SizedBox(height: 8),
        Text('الصلاحيات (${r.perms.length})'),
        Wrap(spacing: 4, children: [for (final p in r.perms) Chip(label: Text(p.split('.').last, style: const TextStyle(fontSize: 11)), side: BorderSide(color: sensitive.contains(p.split('.').last) ? const Color(0xFFF59E0B) : Colors.white24))]),
        const SizedBox(height: 8),
        Text('روابط مستخرجة (${r.urls.length}) — للعرض فقط:'),
        for (final u in r.urls.take(30)) SelectableText(u.replaceFirst('http', 'hxxp').replaceAll('.', '[.]'), textDirection: TextDirection.ltr, style: const TextStyle(fontSize: 12)),
      ]))),
    ];
  }
}