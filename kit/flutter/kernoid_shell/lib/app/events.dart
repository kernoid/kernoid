// SPDX-License-Identifier: MIT
import 'dart:async';

import 'package:kernoid_bridge/kernoid_bridge.dart';

/// What kernoid tells an account's app as it happens – which types changed, that the connection is back after a break,
/// a reminder that is due –, over one connection for all pages and features. It is open while somebody listens.
abstract final class AccountEvents {
  static final _streams = Expando<Stream<AccountEvent>>();

  static Stream<AccountEvent> of(Kernoid account) => _streams[account] ??= _shared(account);

  static Stream<AccountEvent> _shared(Kernoid account) {
    StreamSubscription<AccountEvent>? source;
    late final StreamController<AccountEvent> events;
    events = StreamController.broadcast(
      onListen: () => source = account.watch().listen(events.add, onError: (Object _) {}),
      onCancel: () async {
        await source?.cancel();
        source = null;
      },
    );
    return events.stream;
  }
}

/// Loads a page again when another device, another person or a program changed what it shows. Several changes at once
/// – an import, a sync – load it once.
class ChangeListener {
  ChangeListener(Kernoid account, Set<String> shown, void Function() reload) {
    _events = AccountEvents.of(account).listen((event) {
      if (!event.concerns(shown)) return;
      _soon?.cancel();
      _soon = Timer(const Duration(milliseconds: 300), reload);
    });
  }

  late final StreamSubscription<AccountEvent> _events;
  Timer? _soon;

  void dispose() {
    _events.cancel();
    _soon?.cancel();
  }
}

/// Whether an event may have changed what is shown of these types.
extension Concerns on AccountEvent {
  bool concerns(Set<String> shown) => reconnected || types.any(shown.contains);
}
