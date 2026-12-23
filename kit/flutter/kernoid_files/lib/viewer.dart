// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';
import 'package:url_launcher/url_launcher.dart';

import 'package:kernoid_shell/app/format.dart';
import 'package:kernoid_shell/app/save.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

import 'pdf_view.dart';

import 'package:kernoid_shell/widgets/states.dart';

import 'l10n/files_text.dart';

/// How the viewer shows a file: in the app – text, images, PDF –, or handed to another app of the system (audio,
/// video and the rest; the apps bring no player of their own, docs/plan.md, 7).
enum ViewKind { text, image, pdf, other }

/// What the viewer makes of a media type and a name.
ViewKind viewKindOf(String? mediaType, String name) {
  final type = (mediaType ?? '').toLowerCase().split(';').first.trim();
  final extension = name.contains('.') ? name.split('.').last.toLowerCase() : '';
  if (type == 'application/pdf' || extension == 'pdf') return ViewKind.pdf;
  const images = {'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/bmp'};
  if (images.contains(type) || const {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp'}.contains(extension)) {
    return ViewKind.image;
  }
  const texts = {'application/json', 'application/xml', 'application/javascript', 'application/x-sh'};
  if ((type.startsWith('text/') && type != 'text/html') || texts.contains(type)) return ViewKind.text;
  const textExtensions = {'txt', 'md', 'csv', 'json', 'xml', 'yaml', 'yml', 'toml', 'log', 'ini', 'conf', 'sh'};
  if ((type.isEmpty || type == 'application/octet-stream') && textExtensions.contains(extension)) {
    return ViewKind.text;
  }
  return ViewKind.other;
}

/// What a desktop runs, installs or takes settings from when it is opened: one click on a file somebody else put
/// there must not do that.
const _programs = {
  // Windows
  'exe', 'com', 'scr', 'pif', 'bat', 'cmd', 'ps1', 'ps1xml', 'psm1', 'psd1', 'psc1', 'vb', 'vbs', 'vbe', 'js', 'jse', //
  'ws', 'wsf', 'wsh', 'wsc', 'sct', 'hta', 'msi', 'msp', 'mst', 'msix', 'msixbundle', 'appx', 'appxbundle', //
  'appinstaller',
  'application',
  'appref-ms',
  'cpl',
  'msc',
  'dll',
  'ocx',
  'sys',
  'drv',
  'gadget',
  'lnk',
  'scf',
  'url', //
  'website', 'reg', 'inf', 'ins', 'isp', 'job', 'chm', 'hlp', 'theme', 'themepack', 'deskthemepack', 'diagcab', //
  'library-ms', 'search-ms', 'searchconnector-ms', 'settingcontent-ms', 'xll', 'wll', 'ppam', 'xlam', 'rdp', //
  'iso', 'img', 'vhd', 'vhdx',
  // macOS
  'app', 'command', 'tool', 'terminal', 'term', 'workflow', 'action', 'scpt', 'scptd', 'applescript', 'pkg', 'mpkg', //
  'dmg', 'prefpane', 'mobileconfig', 'inetloc', 'webloc', 'fileloc', 'saver', 'kext', 'plugin',
  // Linux, and what runs everywhere
  'desktop',
  'sh',
  'bash',
  'zsh',
  'csh',
  'ksh',
  'fish',
  'run',
  'appimage',
  'flatpakref',
  'flatpakrepo',
  'snap',
  'deb', //
  'rpm', 'jar', 'jnlp', 'py', 'pyc', 'pyw', 'pyz', 'pyzw', 'pl', 'rb', 'php', 'bin', 'out',
};

/// Whether opening a file of this name runs something – it is saved then, and the user decides.
bool isProgram(String name) {
  // Windows drops dots and spaces at the end, and what follows a colon names a part of the file.
  final plain = name.split(':').first.replaceAll(RegExp(r'[.\s]+$'), '');
  return plain.contains('.') && _programs.contains(plain.split('.').last.toLowerCase());
}

/// Marks a file as one from elsewhere, as browsers do, so that Windows asks before it trusts it and Office keeps its
/// macros off. macOS marks what a sandboxed app writes itself; Linux has no such mark.
Future<void> _markForeign(String path) async {
  if (!Platform.isWindows) return;
  try {
    await File('$path:Zone.Identifier').writeAsString('[ZoneTransfer]\r\nZoneId=3\r\n');
  } catch (_) {
    // A file system without such marks (FAT).
  }
}

/// How much of a text file the viewer shows.
const textLimit = 1024 * 1024;

/// Fetches the file into `directory` and returns its path.
typedef FetchFile = Future<String> Function(String directory);

/// Opens a file: in the viewer when the app can show it, else in another app of the system.
Future<void> viewFile(
  BuildContext context, {
  required String name,
  required String? mediaType,
  required FetchFile fetch,
  VoidCallback? onSave,
}) async {
  final kind = viewKindOf(mediaType, name);
  if (kind == ViewKind.other) {
    await openElsewhere(context, name: name, mediaType: mediaType, fetch: fetch);
    return;
  }
  await Navigator.of(context).push<void>(
    KPageRoute(
      fullscreenDialog: true,
      builder: (_) => ViewerPage(name: name, mediaType: mediaType, kind: kind, fetch: fetch, onSave: onSave),
    ),
  );
}

Future<Directory> _viewed() async => Directory('${(await getTemporaryDirectory()).path}/kernoid-view');

/// A new, empty directory for one file to be viewed, below the app's temporary files ([clearViewed]).
Future<Directory> _scratch() async =>
    Directory('${(await _viewed()).path}/${DateTime.now().microsecondsSinceEpoch}').create(recursive: true);

/// Removes the copies handed to other apps: at the next start, as the other app may still read them, and when the
/// account signs out. Files of vaults are among them, readable.
Future<void> clearViewed() async {
  final viewed = await _viewed();
  if (!await viewed.exists()) return;
  await for (final one in viewed.list()) {
    try {
      await one.delete(recursive: true);
    } catch (_) {
      // Still open in the other app (Windows): the next time.
    }
  }
}

/// Hands a file to another app of the system: the one meant for its type on desktops, the share sheet on phones. What
/// a desktop would run is only saved ([isProgram]).
Future<void> openElsewhere(
  BuildContext context, {
  required String name,
  required String? mediaType,
  required FetchFile fetch,
}) async {
  final messenger = KToast.of(context);
  final l = AppLocalizations.of(context);
  final box = context.findRenderObject() as RenderBox?;
  final origin = box == null || !box.hasSize ? null : box.localToGlobal(Offset.zero) & box.size;
  final phone = defaultTargetPlatform == TargetPlatform.iOS || defaultTargetPlatform == TargetPlatform.android;
  try {
    if (!phone && isProgram(name)) {
      final path = await fetch(await saveDirectory());
      await _markForeign(path);
      messenger.show(l.filesText.programSaved(path));
      return;
    }
    final directory = await _scratch();
    final path = await fetch(directory.path);
    await _markForeign(path);
    if (phone) {
      await SharePlus.instance.share(
        ShareParams(
          files: [XFile(path, mimeType: mediaType)],
          sharePositionOrigin: origin,
        ),
      );
    } else if (isProgram(path.split(Platform.pathSeparator).last) || !await launchUrl(Uri.file(path))) {
      messenger.show(l.filesText.noAppFor(name));
    }
  } catch (error) {
    messenger.show(failureText(l, error));
  }
}

/// A file shown in the app: text, an image to zoom, or a PDF.
class ViewerPage extends StatefulWidget {
  const ViewerPage({
    super.key,
    required this.name,
    required this.mediaType,
    required this.kind,
    required this.fetch,
    this.onSave,
  });

  final String name;
  final String? mediaType;
  final ViewKind kind;
  final FetchFile fetch;
  final VoidCallback? onSave;

  @override
  State<ViewerPage> createState() => _ViewerPageState();
}

class _ViewerPageState extends State<ViewerPage> {
  Directory? _directory;
  String? _path;
  String? _text;
  bool _cut = false;
  Object? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    // What was fetched to be shown goes with the viewer.
    _directory?.delete(recursive: true).ignore();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() => _error = null);
    try {
      final directory = _directory ??= await _scratch();
      final path = _path ?? await widget.fetch(directory.path);
      String? text;
      var cut = false;
      if (widget.kind == ViewKind.text) {
        final file = await File(path).open();
        try {
          final bytes = await file.read(textLimit + 1);
          cut = bytes.length > textLimit;
          text = utf8.decode(cut ? bytes.sublist(0, textLimit) : bytes, allowMalformed: true);
        } finally {
          await file.close();
        }
      }
      if (mounted) {
        setState(() {
          _path = path;
          _text = text;
          _cut = cut;
        });
      }
    } catch (error) {
      if (mounted) setState(() => _error = error);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final k = context.k;
    return KScaffold(
      key: const ValueKey('viewer'),
      background: k.surface,
      topBar: KTopBar(
        title: widget.name,
        actions: [
          if (widget.onSave != null) KIconButton(icon: KIcons.download, tooltip: l.save, onPressed: widget.onSave),
          Builder(
            builder: (button) => KIconButton(
              key: const ValueKey('open-elsewhere'),
              icon: KIcons.externalLink,
              tooltip: l.filesText.openElsewhere,
              onPressed: () => openElsewhere(button, name: widget.name, mediaType: widget.mediaType, fetch: _copy),
            ),
          ),
        ],
      ),
      body: _body(l, k),
    );
  }

  /// The file already here, handed on without fetching it again.
  Future<String> _copy(String directory) async {
    final path = _path;
    if (path == null) return widget.fetch(directory);
    return (await File(path).copy('$directory/${widget.name}')).path;
  }

  Widget _body(AppLocalizations l, KTokens k) {
    if (_error != null) return ErrorView(error: _error!, onRetry: _load);
    final path = _path;
    if (path == null) return const Center(child: KSpinner());
    switch (widget.kind) {
      case ViewKind.text:
        return Column(
          children: [
            if (_cut)
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
                color: k.raised,
                child: Text(l.filesText.textCut, style: KText.small(k)),
              ),
            Expanded(
              child: SingleChildScrollView(
                key: const ValueKey('viewer-text'),
                padding: const EdgeInsets.all(16),
                child: KSelectable.text(_text ?? '', style: KText.mono(k).copyWith(color: k.text)),
              ),
            ),
          ],
        );
      case ViewKind.image:
        return InteractiveViewer(
          key: const ValueKey('viewer-image'),
          maxScale: 8,
          child: Center(
            child: Image.file(
              File(path),
              errorBuilder: (_, error, _) => EmptyView(l.filesText.cannotShow, icon: KIcons.imageOff),
            ),
          ),
        );
      case ViewKind.pdf:
        return PdfView(
          key: const ValueKey('viewer-pdf'),
          path: path,
          error: EmptyView(l.filesText.cannotShow, icon: KIcons.fileX),
        );
      case ViewKind.other:
        return EmptyView(l.filesText.cannotShow, icon: KIcons.fileQuestion);
    }
  }
}
