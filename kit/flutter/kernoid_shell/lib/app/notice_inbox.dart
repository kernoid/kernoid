// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';

import '../feature.dart';
import 'events.dart';

/// The account's inbox of notices (KPR 0019) for as long as it is signed in: how many are unread. It tells its
/// listeners when the inbox changed, here or elsewhere.
class NoticeInbox extends ChangeNotifier {
  NoticeInbox(this.account) {
    _events = AccountEvents.of(account).listen((event) {
      if (event.concerns(const {'Notification'})) unawaited(refresh());
    });
    unawaited(refresh());
  }

  /// Whether the account's server keeps one.
  static bool offeredBy(Kernoid account) => account.offers(capability: KCapability.notifications);

  /// More than this are shown as `99+`.
  static const shownUpTo = 99;

  final Kernoid account;
  late final StreamSubscription<AccountEvent> _events;
  bool _disposed = false;

  int get unread => _unread;
  int _unread = 0;

  Future<void> refresh() async {
    try {
      _unread = await account.unreadNotices();
    } catch (_) {
      // The number stays as it was; the page of the inbox says what went wrong.
    }
    if (!_disposed) notifyListeners();
  }

  @override
  void dispose() {
    _disposed = true;
    unawaited(_events.cancel());
    super.dispose();
  }
}
