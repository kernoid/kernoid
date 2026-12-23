// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';

import '../app/format.dart';
import '../app/notice_inbox.dart';
import '../widgets/states.dart';
import 'account.dart' show KSettingsState;
import 'home.dart' show wideLayout;

/// The inbox of notices from kernoid and from programs built on it: read, opened, deleted here (KPR 0019).
class NoticesPage extends StatefulWidget {
  const NoticesPage({super.key, required this.inbox, required this.onOpen, required this.onOpenLink});

  final NoticeInbox inbox;

  /// Shows what a notice is about.
  final ValueChanged<Notice> onOpen;

  /// Opens a link of a notice's action.
  final ValueChanged<String> onOpenLink;

  @override
  State<NoticesPage> createState() => _NoticesPageState();
}

class _NoticesPageState extends State<NoticesPage> {
  static const _step = 30;

  NoticePage? _page;
  Object? _error;
  int _limit = _step;
  int _asked = 0;

  Kernoid get _account => widget.inbox.account;

  @override
  void initState() {
    super.initState();
    widget.inbox.addListener(_load);
    _load();
  }

  @override
  void dispose() {
    widget.inbox.removeListener(_load);
    super.dispose();
  }

  /// Loads the newest notices; only the latest answer counts, and what is shown stays when it fails later.
  Future<void> _load() async {
    final ask = ++_asked;
    try {
      final page = await _account.notices(limit: _limit);
      if (!mounted || ask != _asked) return;
      setState(() {
        _page = page;
        _error = null;
      });
    } catch (error) {
      if (mounted && ask == _asked && _page == null) setState(() => _error = error);
    }
  }

  Future<void> _run(Future<void> Function() work) async {
    final messenger = KToast.of(context);
    final l = AppLocalizations.of(context);
    try {
      await work();
    } catch (error) {
      messenger.show(l.error(errorText(error)));
    }
    // The list follows, as it listens.
    await widget.inbox.refresh();
  }

  void _read(Notice notice) {
    if (!notice.read) unawaited(_run(() => _account.markNotices(ids: [notice.id], read: true)));
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    return KScaffold(
      topBar: KTopBar(
        title: l.notifications,
        actions: [
          ListenableBuilder(
            listenable: widget.inbox,
            builder: (context, _) {
              const key = ValueKey('mark-all-read');
              final mark = widget.inbox.unread == 0 ? null : () => _run(_account.markAllNoticesRead);
              // On a phone the words would leave no room for the title.
              return MediaQuery.sizeOf(context).width >= wideLayout
                  ? KButton(key: key, tone: KTone.quiet, label: l.markAllRead, onPressed: mark)
                  : KIconButton(key: key, icon: KIcons.listChecks, tooltip: l.markAllRead, onPressed: mark);
            },
          ),
        ],
      ),
      body: _body(l),
    );
  }

  Widget _body(AppLocalizations l) {
    if (_error != null) return ErrorView(error: _error!, onRetry: _load);
    final page = _page;
    if (page == null) return const Center(child: KSpinner());
    if (page.notices.isEmpty && !page.more) return EmptyView(l.noNotifications, icon: KIcons.bell);
    return KRefresh(
      onRefresh: widget.inbox.refresh,
      child: ListView(
        padding: const EdgeInsets.only(bottom: 24),
        children: [
          for (final notice in page.notices) _notice(l, notice),
          if (page.more)
            Padding(
              padding: const EdgeInsets.all(12),
              child: KButton(
                key: const ValueKey('older-notices'),
                tone: KTone.quiet,
                label: l.loadOlder,
                onPressed: () {
                  _limit += _step;
                  _load();
                },
              ),
            ),
        ],
      ),
    );
  }

  Widget _notice(AppLocalizations l, Notice notice) {
    final k = context.k;
    return KListRow(
      key: ValueKey('notice-${notice.id}'),
      divider: true,
      leading: SizedBox(
        width: 10,
        child: notice.read
            ? null
            : Semantics(
                label: l.unread,
                child: Container(
                  width: 8,
                  height: 8,
                  decoration: BoxDecoration(color: k.accent, shape: BoxShape.circle),
                ),
              ),
      ),
      title: Text(notice.title, style: TextStyle(fontWeight: notice.read ? FontWeight.w400 : FontWeight.w600)),
      subtitle: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (notice.text != null) Text(notice.text!, maxLines: 6, overflow: TextOverflow.ellipsis),
          Text(shortDate(context, notice.created)),
          if (notice.actions.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 6),
              child: Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final action in notice.actions)
                    KButton(
                      label: action.label,
                      onPressed: () {
                        _read(notice);
                        widget.onOpenLink(action.link);
                      },
                    ),
                ],
              ),
            ),
        ],
      ),
      trailing: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          KIconButton(
            key: ValueKey('read-${notice.id}'),
            icon: notice.read ? KIcons.mail : KIcons.mailOpen,
            tooltip: notice.read ? l.markUnread : l.markRead,
            onPressed: () => _run(() => _account.markNotices(ids: [notice.id], read: !notice.read)),
          ),
          KIconButton(
            key: ValueKey('delete-${notice.id}'),
            icon: KIcons.trash2,
            tooltip: l.delete,
            onPressed: () => _run(() => _account.deleteNotices(ids: [notice.id])),
          ),
        ],
      ),
      onTap: () {
        _read(notice);
        widget.onOpen(notice);
      },
    );
  }
}

/// How the account hears of each kind of notice besides the inbox: as the organisation sets it, or as chosen here.
class NoticeSettings extends StatefulWidget {
  const NoticeSettings({super.key, required this.account});

  final Kernoid account;

  @override
  State<NoticeSettings> createState() => _NoticeSettingsState();
}

class _NoticeSettingsState extends KSettingsState<NoticeSettings> {
  List<NoticeKind> _kinds = const [];

  @override
  Future<void> load() async =>
      _kinds = await widget.account.noticeKinds(language: Localizations.localeOf(context).toLanguageTag());

  Future<void> _choose(NoticeKind kind, NoticeChoice? choice) => save(() async {
    try {
      await widget.account.chooseNotices(program: kind.program, kind: kind.name, choice: choice);
    } finally {
      await load();
    }
  });

  /// What the kind is called, as the server says – one older than 0.10 does not.
  static String _name(AppLocalizations l, NoticeKind kind) => switch ((kind.program, kind.name)) {
    _ when kind.title != null => kind.title!,
    ('kernoid', 'task.alert') => l.noticeTaskAlert,
    ('kernoid', 'account.password_set') => l.noticePasswordSet,
    ('kernoid', 'link.arrivals') => l.noticeLinkArrivals,
    ('kernoid', 'webhook.paused') => l.noticeWebhookPaused,
    _ => '${kind.programName}: ${kind.name}',
  };

  Widget _kind(AppLocalizations l, NoticeKind kind) {
    final id = '${kind.program}-${kind.name}';
    final now = kind.choice;
    void change({bool? push, bool? mail, String? every}) =>
        _choose(kind, NoticeChoice(push: push ?? now.push, mail: mail ?? now.mail, every: every ?? now.every));
    return Padding(
      key: ValueKey('kind-$id'),
      padding: const EdgeInsets.only(bottom: 16),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          KSelect<bool>(
            key: ValueKey('own-$id'),
            label: _name(l, kind),
            value: kind.own,
            options: [(false, l.noticeAsTenant), (true, l.noticeOwn)],
            onChanged: busy ? null : (own) => _choose(kind, own ? now : null),
          ),
          if (kind.own) ...[
            KToggleRow(
              key: ValueKey('push-$id'),
              title: Text(l.noticePush),
              value: now.push,
              onChanged: busy ? null : (on) => change(push: on),
            ),
            KToggleRow(
              key: ValueKey('mail-$id'),
              title: Text(l.noticeMail),
              value: now.mail,
              onChanged: busy || kind.security ? null : (on) => change(mail: on),
            ),
            if (now.mail && !kind.security)
              KSelect<String>(
                key: ValueKey('every-$id'),
                label: l.noticeWhen,
                value: now.every,
                options: [
                  ('now', l.noticeNow),
                  ('hourly', l.noticeHourly),
                  ('daily', l.noticeDaily),
                  ('weekly', l.noticeWeekly),
                ],
                onChanged: busy ? null : (every) => change(every: every),
              ),
          ],
          if (kind.security)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(l.noticeSecurity, style: KText.small(context.k)),
            ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    if (!loaded) return const KProgressBar();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [for (final kind in _kinds) _kind(l, kind), noteLine('notices-note')],
    );
  }
}
