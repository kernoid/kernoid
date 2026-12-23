// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:file_selector/file_selector.dart';

import 'package:kernoid_shell/app/format.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_ui/ui.dart';

import 'l10n/mail_text.dart';

/// How a message went out.
enum Sent { encrypted, plain }

/// How a message refers to another – the kinds of [Kernoid.replyDraft].
enum Reply { reply, replyAll, forward }

/// Writes a message – a new one, or a reply to or a forward of the email [replyTo] – and says how it went out. Returns
/// whether it was sent.
Future<bool> writeMessage(
  BuildContext context,
  Kernoid account, {
  String to = '',
  String? replyTo,
  String? replyAccount,
  Reply kind = Reply.reply,
}) async {
  final sent = await Navigator.of(context).push<Sent>(
    KPageRoute(
      fullscreenDialog: true,
      builder: (_) => ComposePage(account: account, to: to, replyTo: replyTo, replyAccount: replyAccount, kind: kind),
    ),
  );
  if (sent == null || !context.mounted) return false;
  final l = AppLocalizations.of(context);
  KToast.of(context).show(sent == Sent.encrypted ? l.mailText.sentEncrypted : l.mailText.messageSent);
  return true;
}

/// A message in plain text, new or a reply or forward, with files attached. End-to-end encrypted and signed whenever
/// every recipient has a key and the user's key is unlocked – without a setting; the view says beforehand which it
/// will be (KPR 0006, 5.3). Pops how it was sent.
class ComposePage extends StatefulWidget {
  const ComposePage({
    super.key,
    required this.account,
    this.to = '',
    this.replyTo,
    this.replyAccount,
    this.kind = Reply.reply,
  });

  final Kernoid account;

  /// Recipients to begin with, e.g. a contact's address.
  final String to;

  /// The email answered or forwarded, as [kind] says.
  final String? replyTo;

  /// The account [replyTo] lies in – a shared mailbox –, or none for the user's own.
  final String? replyAccount;
  final Reply kind;

  @override
  State<ComposePage> createState() => _ComposePageState();
}

class _ComposePageState extends State<ComposePage> {
  final _form = GlobalKey<FormState>();
  late final _to = TextEditingController(text: widget.to);
  final _cc = TextEditingController();
  final _bcc = TextEditingController();
  final _subject = TextEditingController();
  final _text = TextEditingController();
  bool _copies = false;

  /// The thread a reply belongs to, and the attachments of a message forwarded.
  List<String> _inReplyTo = const [];
  List<String> _references = const [];
  final List<DraftAttachment> _forwarded = [];

  /// The attachments of an end-to-end encrypted message forwarded – read from it again, decrypted, when sending.
  final List<DraftPart> _forwardedParts = [];

  /// Files of the device, by path.
  final List<XFile> _files = [];
  late bool _loading = widget.replyTo != null;
  bool _busy = false;
  String? _error;
  SendPlan? _plan;
  Timer? _debounce;
  int _asked = 0;

  /// What the view held before the user changed anything: leaving it then asks nothing.
  String _begun = '';

  String get _content => [
    for (final field in [_to, _cc, _bcc, _subject, _text]) field.text,
    for (final a in _forwarded) a.blobId,
    for (final p in _forwardedParts) p.name,
    for (final file in _files) file.path,
  ].join('\u0000');

  @override
  void initState() {
    super.initState();
    _begun = _content;
    for (final field in [_to, _cc, _bcc]) {
      field.addListener(_toChanged);
    }
    if (widget.to.isNotEmpty) _toChanged();
    // The words around the quote come from the localizations, which initState may not read yet.
    if (widget.replyTo case final id?) WidgetsBinding.instance.addPostFrameCallback((_) => _begin(id));
  }

  /// Fills the view from the email answered or forwarded – the words around the quote in the user's language.
  Future<void> _begin(String id) async {
    if (!mounted) return;
    try {
      final l = AppLocalizations.of(context);
      final draft = await widget.account.replyDraft(
        accountId: widget.replyAccount,
        emailId: id,
        kind: widget.kind.name,
        phrases: ReplyPhrases(
          wrote: l.mailText.quoteWrote('{date}', '{who}'),
          forwarded: l.mailText.quoteForwarded,
          from: l.mailText.from,
          date: l.mailText.date,
          subject: l.mailText.subject,
          to: l.mailText.to,
          dateFormat: l.mailText.quoteDateFormat,
        ),
      );
      if (!mounted) return;
      setState(() {
        _to.text = draft.to;
        _cc.text = draft.cc;
        _copies = draft.cc.isNotEmpty;
        _subject.text = draft.subject;
        _text.text = draft.text;
        _inReplyTo = draft.inReplyTo;
        _references = draft.references;
        _forwarded.addAll(draft.attachments);
        _forwardedParts.addAll(draft.parts);
        _begun = _content;
      });
    } catch (error) {
      if (mounted) setState(() => _error = errorText(error));
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _attach() async {
    final files = await openFiles();
    if (files.isNotEmpty && mounted) setState(() => _files.addAll(files));
  }

  @override
  void dispose() {
    _debounce?.cancel();
    _to.dispose();
    _cc.dispose();
    _bcc.dispose();
    _subject.dispose();
    _text.dispose();
    super.dispose();
  }

  /// Every address in To, Cc and Bcc, without names.
  List<String> get _recipients => [
    for (final field in [_to, _cc, _bcc]) ...addresses(field.text),
  ];

  /// Asks how it would go out, once typing pauses; only the latest answer counts.
  void _toChanged() {
    _debounce?.cancel();
    _debounce = Timer(const Duration(milliseconds: 400), () async {
      final ask = ++_asked;
      final recipients = _recipients;
      if (recipients.isEmpty) {
        if (mounted) setState(() => _plan = null);
        return;
      }
      try {
        final plan = await widget.account.sendPlan(to: recipients);
        if (mounted && ask == _asked) setState(() => _plan = plan);
      } catch (_) {
        if (mounted && ask == _asked) setState(() => _plan = null);
      }
    });
  }

  /// Leaves the view – a message not sent yet only when the user says so.
  Future<void> _leave() async {
    if (_busy) return;
    final l = AppLocalizations.of(context);
    if (_content != _begun &&
        !await confirmAction(context, text: l.mailText.discardAsk, confirm: l.mailText.discard, danger: true)) {
      return;
    }
    if (mounted) Navigator.of(context).pop();
  }

  /// Sends it. What the view promised holds: a message that turns out not to be encrypted – a key locked or changed
  /// meanwhile – goes only if the view said so, or after asking.
  Future<void> _send({bool plain = false}) async {
    if (!_form.currentState!.validate()) return;
    final shown = _plan;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final sending = await widget.account.sendDraft(
        plain: plain || (shown != null && !shown.encrypted),
        draft: EmailDraft(
          to: _to.text,
          cc: _cc.text,
          bcc: _bcc.text,
          subject: _subject.text,
          text: _text.text,
          inReplyTo: _inReplyTo,
          references: _references,
          attachments: _forwarded,
          parts: _forwardedParts,
          files: [for (final file in _files) file.path],
        ),
      );
      if (!mounted) return;
      if (sending.sent) {
        Navigator.of(context).pop(sending.encrypted ? Sent.encrypted : Sent.plain);
        return;
      }
      final reason = sending.reason ?? '';
      setState(() {
        _busy = false;
        _plan = SendPlan(encrypted: false, reason: reason);
      });
      final l = AppLocalizations.of(context);
      final sure = await confirmAction(
        context,
        text: l.mailText.sendPlainAsk(reason),
        confirm: l.mailText.sendPlain,
        danger: true,
      );
      if (sure && mounted) await _send(plain: true);
    } catch (error) {
      if (mounted) setState(() => _error = errorText(error));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final plan = _plan;
    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (popped, _) {
        if (!popped) _leave();
      },
      child: KScaffold(
        topBar: KTopBar(
          title: l.mailText.write,
          actions: [
            Padding(
              padding: const EdgeInsets.only(right: 12),
              child: KButton(
                tone: KTone.primary,
                key: const ValueKey('send'),
                onPressed: _busy || _loading ? null : _send,
                icon: plan?.encrypted ?? false ? KIcons.lock : KIcons.send,
                label: l.mailText.send,
              ),
            ),
          ],
        ),
        body: _loading
            ? const Center(child: KSpinner())
            : Form(
                key: _form,
                child: ListView(
                  padding: const EdgeInsets.all(16),
                  children: [
                    KTextFormField(
                      key: const ValueKey('to'),
                      controller: _to,
                      label: l.mailText.to,
                      suffix: _copies
                          ? null
                          : KButton(
                              tone: KTone.quiet,
                              key: const ValueKey('show-cc'),
                              onPressed: () => setState(() => _copies = true),
                              label: '${l.mailText.cc} ${l.mailText.bcc}',
                            ),
                      keyboardType: TextInputType.emailAddress,
                      autocorrect: false,
                      validator: (_) => _recipients.isEmpty ? l.required : null,
                    ),
                    if (_copies) ...[
                      KTextFormField(
                        key: const ValueKey('cc'),
                        controller: _cc,
                        label: l.mailText.cc,
                        keyboardType: TextInputType.emailAddress,
                        autocorrect: false,
                      ),
                      KTextFormField(
                        key: const ValueKey('bcc'),
                        controller: _bcc,
                        label: l.mailText.bcc,
                        keyboardType: TextInputType.emailAddress,
                        autocorrect: false,
                      ),
                    ],
                    if (plan != null)
                      Padding(
                        key: const ValueKey('send-plan'),
                        padding: const EdgeInsets.only(top: 8),
                        child: Row(
                          children: [
                            Icon(
                              plan.encrypted ? KIcons.lock : KIcons.lockOpen,
                              size: 16,
                              color: plan.encrypted ? context.k.accentSmall : context.k.muted,
                            ),
                            const SizedBox(width: 6),
                            Expanded(
                              child: Text(
                                plan.encrypted ? l.mailText.willEncrypt : l.mailText.wontEncrypt(plan.reason ?? ''),
                                style: KText.small(context.k)
                                    .copyWith(color: plan.encrypted ? context.k.accentSmall : context.k.muted),
                              ),
                            ),
                          ],
                        ),
                      ),
                    KTextFormField(key: const ValueKey('subject'), controller: _subject, label: l.mailText.subject),
                    const SizedBox(height: 12),
                    KTextFormField(
                      key: const ValueKey('text'),
                      controller: _text,
                      label: l.mailText.message,
                      minLines: 10,
                      maxLines: null,
                    ),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        for (final a in _forwarded)
                          KChip(
                            key: ValueKey('attachment-${a.name}'),
                            icon: KIcons.paperclip,
                            label: '${a.name} · ${bytes(a.size)}',
                            tooltip: l.remove,
                            onDeleted: () => setState(() => _forwarded.remove(a)),
                          ),
                        for (final p in _forwardedParts)
                          KChip(
                            key: ValueKey('attachment-${p.name}'),
                            icon: KIcons.lock,
                            label: '${p.name} · ${bytes(p.size)}',
                            tooltip: l.remove,
                            onDeleted: () => setState(() => _forwardedParts.remove(p)),
                          ),
                        for (final file in _files)
                          KChip(
                            key: ValueKey('attachment-${file.name}'),
                            icon: KIcons.paperclip,
                            label: file.name,
                            tooltip: l.remove,
                            onDeleted: () => setState(() => _files.remove(file)),
                          ),
                        KButton(
                          tone: KTone.quiet,
                          key: const ValueKey('attach'),
                          onPressed: _busy ? null : _attach,
                          icon: KIcons.paperclip,
                          label: l.mailText.attachFile,
                        ),
                      ],
                    ),
                    if (_error != null) ...[
                      const SizedBox(height: 12),
                      Text(_error!, style: TextStyle(color: context.k.error)),
                    ],
                  ],
                ),
              ),
      ),
    );
  }
}

/// The addresses in what someone typed into an address field: `Name <a@b>, c@d` gives `a@b` and `c@d`.
List<String> addresses(String field) => [
  for (final part in field.split(RegExp(r'[,;]')))
    if (RegExp(r'<([^>]*@[^>]*)>').firstMatch(part) case final bracketed?)
      bracketed.group(1)!.trim()
    else if (part.trim().contains('@'))
      part.trim(),
];
