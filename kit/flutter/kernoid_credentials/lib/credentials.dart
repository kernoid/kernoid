// SPDX-License-Identifier: MIT
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:path_provider/path_provider.dart';

import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/app/key_store.dart';
import 'package:kernoid_shell/widgets/states.dart';
import 'package:kernoid_ui/ui.dart';

import 'l10n/credentials_text.dart';

/// The key store's entry of the key the credentials are sealed with.
const _sealingKey = 'kernoid.credentials';

/// Opens the credentials of this device: the sealing key from the key store (made the first time), the file in the
/// app's support directory.
Future<CredentialWallet> openCredentials(List<List<int>> accessAnchors) async {
  var key = await KeyStore.instance.read(key: _sealingKey);
  if (key == null) {
    final random = Random.secure();
    key = base64.encode(List<int>.generate(32, (_) => random.nextInt(256)));
    await KeyStore.instance.write(key: _sealingKey, value: key);
  }
  final directory = await getApplicationSupportDirectory();
  return CredentialWallet.open(
    path: '${directory.path}/credentials.sealed',
    key: base64.decode(key),
    accessAnchors: [for (final a in accessAnchors) Uint8List.fromList(a)],
  );
}

String _pretty(String json) {
  try {
    return const JsonEncoder.withIndent('  ').convert(jsonDecode(json));
  } catch (_) {
    return json;
  }
}

/// The credentials held, with receiving and answering.
class CredentialsPage extends StatefulWidget {
  const CredentialsPage({super.key, required this.accessAnchors});

  final List<List<int>> accessAnchors;

  @override
  State<CredentialsPage> createState() => _CredentialsPageState();
}

class _CredentialsPageState extends State<CredentialsPage> {
  CredentialWallet? _wallet;
  Object? _error;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    _open();
  }

  Future<void> _open() async {
    try {
      final wallet = await openCredentials(widget.accessAnchors);
      if (mounted) setState(() => _wallet = wallet);
    } catch (e) {
      if (mounted) setState(() => _error = e);
    }
  }

  Future<void> _receive(CredentialWallet wallet) async {
    final t = AppLocalizations.of(context).credentialsText;
    final link = await askText(context, title: t.receiveTitle, confirm: t.receive, label: t.offerLink);
    if (link == null || link.trim().isEmpty || !mounted) return;
    final messenger = KToast.of(context);
    setState(() => _busy = true);
    try {
      try {
        await wallet.receive(offerUri: link.trim());
      } on KernoidError catch (e) {
        // The offer asks for a code the issuer sent apart.
        if (!e.message.contains('tx_code') || !mounted) rethrow;
        final code = await askText(context, title: t.receiveTitle, confirm: t.receive, label: t.transactionCode);
        if (code == null || code.isEmpty) return;
        await wallet.receive(offerUri: link.trim(), txCode: code);
      }
    } catch (e) {
      messenger.show(e is KernoidError ? e.message : '$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _present(CredentialWallet wallet) async {
    final t = AppLocalizations.of(context).credentialsText;
    final link = await askText(context, title: t.presentTitle, confirm: t.present, label: t.requestLink);
    if (link == null || link.trim().isEmpty || !mounted) return;
    final messenger = KToast.of(context);
    PresentationRequest request;
    try {
      request = await wallet.request(uri: link.trim());
    } catch (e) {
      messenger.show(e is KernoidError ? e.message : '$e');
      return;
    }
    if (!mounted) return;
    final chosen = await showKDialog<List<(String, String)>>(
      context,
      dismissible: false,
      builder: (context) => _Answer(request: request),
    );
    try {
      if (chosen == null) {
        await wallet.decline(handle: request.handle);
        messenger.show(t.declined);
      } else {
        await wallet.present(handle: request.handle, chosen: chosen);
        messenger.show(t.shared);
      }
    } catch (e) {
      messenger.show(e is KernoidError ? e.message : '$e');
    }
  }

  Future<void> _remove(CredentialWallet wallet, HeldCredential c) async {
    final t = AppLocalizations.of(context).credentialsText;
    if (!await confirmAction(context, text: t.removeConfirm, confirm: t.remove, danger: true)) return;
    wallet.remove(id: c.id);
    if (mounted) setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final t = l.credentialsText;
    final k = context.k;
    final wallet = _wallet;
    if (_error != null) {
      return Center(child: Text(t.notOpened('$_error'), style: KText.body(k)));
    }
    if (wallet == null) return const KLoading();
    final held = wallet.list();
    return KScaffold(
      topBar: KTopBar(
        title: t.credentials,
        actions: [
          KIconButton(
            key: const ValueKey('credentials-present'),
            icon: KIcons.shieldCheck,
            tooltip: t.present,
            onPressed: _busy ? null : () => _present(wallet),
          ),
          KIconButton(
            key: const ValueKey('credentials-receive'),
            icon: KIcons.download,
            tooltip: t.receive,
            onPressed: _busy ? null : () => _receive(wallet),
          ),
        ],
      ),
      body: held.isEmpty
          ? EmptyView(t.noCredentials, icon: KIcons.badgeCheck)
          : ListView(
              children: [
                for (final c in held)
                  KListRow(
                    key: ValueKey('credential-${c.id}'),
                    leading: Icon(KIcons.badgeCheck, color: k.accentSmall),
                    title: Text(c.credentialType),
                    subtitle: Text(t.issuedBy(c.issuer)),
                    divider: true,
                    onTap: () => showNote(context, text: _pretty(c.claimsJson), close: l.close),
                    trailing: KIconButton(icon: KIcons.trash2, tooltip: t.remove, onPressed: () => _remove(wallet, c)),
                  ),
              ],
            ),
    );
  }
}

/// What the verifier asks and what each choice would show; answers with the pairs (query id, credential id).
class _Answer extends StatefulWidget {
  const _Answer({required this.request});

  final PresentationRequest request;

  @override
  State<_Answer> createState() => _AnswerState();
}

class _AnswerState extends State<_Answer> {
  late final Map<String, String> _choice = {
    for (final r in widget.request.requested)
      if (r.candidates.isNotEmpty) r.queryId: r.candidates.first.credentialId,
  };

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final t = l.credentialsText;
    final k = context.k;
    final complete = widget.request.requested.every((r) => _choice.containsKey(r.queryId));
    return KDialog(
      title: t.presentTitle,
      scrollable: true,
      width: 520,
      content: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(t.asks(widget.request.verifier), style: KText.label(k)),
          const SizedBox(height: 8),
          for (final r in widget.request.requested) ...[
            if (r.candidates.isEmpty)
              Text(t.nothingAnswers, style: KText.small(k))
            else
              for (final c in r.candidates)
                KListRow(
                  key: ValueKey('candidate-${r.queryId}-${c.credentialId}'),
                  selected: _choice[r.queryId] == c.credentialId,
                  title: Text(t.wouldShow),
                  subtitle: Text(_pretty(c.showsJson)),
                  onTap: () => setState(() => _choice[r.queryId] = c.credentialId),
                ),
            const SizedBox(height: 8),
          ],
        ],
      ),
      actions: [
        KButton(key: const ValueKey('request-decline'), label: t.decline, onPressed: () => Navigator.of(context).pop()),
        KButton(
          key: const ValueKey('request-share'),
          label: t.share,
          tone: KTone.primary,
          onPressed: complete
              ? () => Navigator.of(context).pop([for (final e in _choice.entries) (e.key, e.value)])
              : null,
        ),
      ],
    );
  }
}
