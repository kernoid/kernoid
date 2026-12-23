// SPDX-License-Identifier: MIT

import 'package:flutter/foundation.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_ui/ui.dart';
import 'package:url_launcher/url_launcher.dart';

import '../app/notice_inbox.dart';
import '../feature.dart';
import 'account.dart';
import 'login.dart';
import 'notices.dart';
import 'settings.dart';

/// Where the wide layout begins: a side bar and panes side by side instead of a bar and pages on top of each other.
const wideLayout = 840.0;

/// The signed-in app: the features the server offers and the account – the same functions on every screen size, laid
/// out for it. Wide: a side bar with the word mark, the sections and the account at its foot; narrow: a bar of the
/// sections at the bottom (KPR 0008, 19). Without an account – an app with features that work on the device – it shows
/// those features alone, and the login where the account would be – or, in an app that does not offer it there
/// ([offersLogin]), the settings of this device.
class HomePage extends StatefulWidget {
  const HomePage({
    super.key,
    required this.account,
    required this.features,
    required this.onSignOut,
    this.onSignedIn,
    this.notice,
    this.offersLogin = true,
    this.onSignIn,
  });

  /// None before anyone signs in.
  final Kernoid? account;

  /// The app's features, in their order; those the server does not offer – without an account: those that need one –
  /// are left out.
  final List<KFeature> features;
  final VoidCallback onSignOut;

  /// Called by the login shown without an account.
  final ValueChanged<Kernoid>? onSignedIn;

  /// Why a kept login could not be resumed – shown with the login, or with the settings.
  final String? notice;

  /// Whether the login stands where the account would be while there is none.
  final bool offersLogin;

  /// Shows the login on a page of its own – offered beside [notice] in the settings.
  final void Function(BuildContext context)? onSignIn;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  /// Which section shows: the features by their number, then the account; [_inboxSection] the inbox of notices, which
  /// has a place of its own in the side bar only.
  int _section = 0;
  static const _inboxSection = -1;

  /// The page of the chosen feature a notice opened, instead of its usual one; each is a new one.
  Widget? _opened;
  int _openedCount = 0;

  /// The notices, where the server keeps them.
  NoticeInbox? _inbox;

  /// The features the server offers, with what each keeps while the account is signed in.
  late final List<(KFeature, KFeatureSession)> _features;

  /// The account's own picture, at the foot of the side bar and atop the account page – only a login of OpenID Connect
  /// may read it (an app password may not).
  final _picture = ValueNotifier<Uint8List?>(null);

  @override
  void initState() {
    super.initState();
    final account = widget.account;
    _features = account == null
        ? [
            for (final feature in widget.features)
              if (feature.onDevice) (feature, feature.startOnDevice(context)),
          ]
        : [
            for (final feature in widget.features)
              if (feature.offeredBy(account)) (feature, feature.start(context, account)),
          ];
    if (account != null && NoticeInbox.offeredBy(account)) _inbox = NoticeInbox(account);
    _loadPicture();
  }

  /// Whether the settings of this device stand where the account would be.
  bool get _settings => widget.account == null && !widget.offersLogin;

  void _go(int section) => setState(() {
    _section = section;
    _opened = null;
  });

  /// Shows what a notice is about: the page of the feature that knows it, the account for its password, else the
  /// notice's link.
  void _openNotice(Notice notice) {
    final account = widget.account!;
    for (final (i, (feature, _)) in _features.indexed) {
      final page = feature.pageFor(account, notice);
      if (page == null) continue;
      _leaveInbox();
      setState(() {
        _section = i;
        _opened = page;
        _openedCount++;
      });
      return;
    }
    if (notice.program == 'kernoid' && notice.subject.startsWith('password:')) {
      _leaveInbox();
      _go(_features.length);
    } else if (notice.link case final link?) {
      _openLink(link);
    }
  }

  /// On a phone the inbox lies on top of the home.
  void _leaveInbox() => Navigator.of(context).popUntil((route) => route.isFirst);

  /// Opens a link of a notice in the browser: of the account's own server, or anyone's over HTTPS – no other.
  Future<void> _openLink(String link) async {
    final messenger = KToast.of(context);
    final l = AppLocalizations.of(context);
    final uri = Uri.tryParse(link);
    final server = Uri.tryParse(widget.account!.server);
    final web = uri != null && (uri.isScheme('https') || uri.isScheme('http')) && uri.host.isNotEmpty;
    final own = web && server != null && uri.origin == server.origin;
    if (!web || !(own || uri.isScheme('https')) || !await launchUrl(uri, mode: LaunchMode.externalApplication)) {
      messenger.show(l.noticeGone);
    }
  }

  void _showInbox() => Navigator.of(context).push(KPageRoute<void>(builder: (_) => _inboxPage()));

  Widget _inboxPage() => NoticesPage(inbox: _inbox!, onOpen: _openNotice, onOpenLink: _openLink);

  Future<void> _loadPicture() async {
    final account = widget.account;
    if (account == null || !account.settingsAvailable()) return;
    try {
      final picture = await account.ownAvatar();
      if (mounted) _picture.value = picture;
    } catch (_) {
      // Without the picture the initials stand in for it.
    }
  }

  @override
  void dispose() {
    for (final (_, session) in _features) {
      session.dispose();
    }
    _inbox?.dispose();
    _picture.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final l = AppLocalizations.of(context);
    final k = context.k;
    final account = widget.account;
    final sections = [for (final (feature, _) in _features) (feature.id, feature.icon, feature.label(l))];
    final wide = MediaQuery.sizeOf(context).width >= wideLayout;
    final Widget page;
    if (_section == _inboxSection) {
      page = KeyedSubtree(key: const ValueKey('notifications'), child: _inboxPage());
    } else if (_section < _features.length) {
      final feature = _features[_section].$1;
      page = KeyedSubtree(
        key: ValueKey(_opened == null ? feature.id : '${feature.id}-$_openedCount'),
        child: account == null ? feature.pageOnDevice() : _opened ?? feature.page(account),
      );
    } else if (_settings) {
      page = SettingsPage(notice: widget.notice, onSignIn: widget.onSignIn);
    } else if (account == null) {
      page = LoginPage(key: const ValueKey('login'), onSignedIn: widget.onSignedIn ?? (_) {}, notice: widget.notice);
    } else {
      page = AccountPage(
        account: account,
        onSignOut: widget.onSignOut,
        features: _features,
        picture: _picture,
        inbox: _inbox,
        onOpenInbox: wide ? null : _showInbox,
      );
    }
    final name = account?.username;
    if (wide) {
      return KScaffold(
        background: k.bg,
        body: Row(
          children: [
            Container(
              width: 212,
              decoration: BoxDecoration(
                color: k.panel,
                border: Border(right: BorderSide(color: k.line)),
              ),
              child: SafeArea(
                right: false,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(10, 14, 10, 10),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      const Padding(padding: EdgeInsets.fromLTRB(10, 2, 10, 18), child: KBrandMark(size: 19)),
                      for (final (i, (id, icon, label)) in sections.indexed)
                        KSideItem(
                          key: ValueKey('nav-$id'),
                          icon: icon,
                          label: label,
                          selected: _section == i,
                          onTap: () => _go(i),
                        ),
                      const Spacer(),
                      if (_inbox case final inbox?)
                        ListenableBuilder(
                          listenable: inbox,
                          builder: (context, _) => Semantics(
                            value: inbox.unread == 0 ? null : l.unreadNotifications(inbox.unread),
                            child: KSideItem(
                              key: const ValueKey('nav-notifications'),
                              icon: KIcons.bell,
                              label: l.notifications,
                              count: inbox.unread,
                              countUpTo: NoticeInbox.shownUpTo,
                              selected: _section == _inboxSection,
                              onTap: () => _go(_inboxSection),
                            ),
                          ),
                        ),
                      const Padding(padding: EdgeInsets.symmetric(vertical: 8), child: KDivider()),
                      if (_settings)
                        KSideItem(
                          key: const ValueKey('nav-settings'),
                          icon: KIcons.sunMoon,
                          label: l.settings,
                          selected: _section == sections.length,
                          onTap: () => _go(sections.length),
                        )
                      else
                        _AccountItem(
                          key: const ValueKey('nav-account'),
                          name: name ?? l.onThisDevice,
                          picture: account == null ? null : _picture,
                          label: account == null ? l.signIn : l.account,
                          selected: _section == sections.length,
                          onTap: () => _go(sections.length),
                        ),
                    ],
                  ),
                ),
              ),
            ),
            // The status bar of a tablet lies on a strip of its own: not every page of columns has a bar to grow by it.
            Expanded(
              child: ColoredBox(
                color: k.panel,
                child: SafeArea(left: false, bottom: false, child: page),
              ),
            ),
          ],
        ),
      );
    }
    return KScaffold(
      body: page,
      bottom: Container(
        decoration: BoxDecoration(
          color: k.panel,
          border: Border(top: BorderSide(color: k.line)),
        ),
        child: SafeArea(
          top: false,
          child: SizedBox(
            height: 60,
            child: Row(
              children: [
                for (final (i, (id, icon, label)) in [
                  ...sections,
                  if (_settings)
                    ('settings', KIcons.sunMoon, l.settings)
                  else if (account == null)
                    ('account', KIcons.logIn, l.signIn)
                  else
                    ('account', KIcons.user, l.account),
                ].indexed)
                  Expanded(
                    child: ListenableBuilder(
                      listenable: Listenable.merge([_inbox]),
                      builder: (context, _) => _BottomItem(
                        key: ValueKey('nav-$id'),
                        icon: icon,
                        label: label,
                        // The inbox is on the account page: its number is there.
                        count: i == sections.length ? _inbox?.unread ?? 0 : 0,
                        selected: _section == i || (i == sections.length && _section == _inboxSection),
                        onTap: () => _go(i),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// The account at the foot of the side bar: its avatar and address.
class _AccountItem extends StatefulWidget {
  const _AccountItem({
    super.key,
    required this.name,
    required this.picture,
    required this.label,
    required this.selected,
    required this.onTap,
  });

  final String name;

  /// None without an account: an icon of signing in stands in for the avatar.
  final ValueListenable<Uint8List?>? picture;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  State<_AccountItem> createState() => _AccountItemState();
}

class _AccountItemState extends State<_AccountItem> {
  bool _hover = false;

  @override
  Widget build(BuildContext context) {
    final k = context.k;
    return Semantics(
      button: true,
      label: widget.label,
      child: MouseRegion(
        cursor: SystemMouseCursors.click,
        onEnter: (_) => setState(() => _hover = true),
        onExit: (_) => setState(() => _hover = false),
        child: GestureDetector(
          onTap: widget.onTap,
          child: Container(
            padding: const EdgeInsets.all(8),
            decoration: BoxDecoration(
              color: widget.selected
                  ? k.accentSoft
                  : _hover
                  ? k.hover
                  : KColor.transparent,
              borderRadius: BorderRadius.circular(KSize.radiusSmall),
            ),
            child: Row(
              children: [
                if (widget.picture case final kept?)
                  ValueListenableBuilder(
                    valueListenable: kept,
                    builder: (context, picture, _) => KAvatar(name: widget.name, size: 30, image: picture),
                  )
                else
                  SizedBox(width: 30, height: 30, child: Icon(KIcons.logIn, size: 18, color: k.muted)),
                const SizedBox(width: 10),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(widget.label, style: KText.label(k)),
                      Text(
                        widget.name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: KText.small(k).copyWith(fontSize: 12),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// A section in the bottom bar: its icon over its name, the chosen one in the accent with a mark above.
class _BottomItem extends StatelessWidget {
  const _BottomItem({
    super.key,
    required this.icon,
    required this.label,
    this.count = 0,
    required this.selected,
    required this.onTap,
  });

  final IconData icon;
  final String label;

  /// Unread notices behind it.
  final int count;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final k = context.k;
    final color = selected ? k.accentSmall : k.muted;
    return Semantics(
      button: true,
      selected: selected,
      label: label,
      value: count == 0 ? null : AppLocalizations.of(context).unreadNotifications(count),
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: onTap,
        child: Column(
          mainAxisAlignment: MainAxisAlignment.center,
          children: [
            AnimatedContainer(
              duration: const Duration(milliseconds: 150),
              width: 32,
              height: 3,
              margin: const EdgeInsets.only(bottom: 7),
              decoration: BoxDecoration(
                color: selected ? k.accent : KColor.transparent,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
            Stack(
              clipBehavior: Clip.none,
              children: [
                Icon(icon, size: 20, color: color),
                if (count > 0)
                  Positioned(
                    left: 12,
                    top: -5,
                    child: Container(
                      key: const ValueKey('unread-badge'),
                      padding: const EdgeInsets.symmetric(horizontal: 4),
                      decoration: BoxDecoration(color: k.accent, borderRadius: BorderRadius.circular(8)),
                      child: Text(
                        count > NoticeInbox.shownUpTo ? '${NoticeInbox.shownUpTo}+' : '$count',
                        style: KText.small(k).copyWith(fontSize: 10, color: k.accentText, fontWeight: FontWeight.w600),
                      ),
                    ),
                  ),
              ],
            ),
            const SizedBox(height: 3),
            Text(
              label,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: KText.small(k)
                  .copyWith(fontSize: 11, color: selected ? k.text : k.muted, fontWeight: FontWeight.w500),
            ),
          ],
        ),
      ),
    );
  }
}
