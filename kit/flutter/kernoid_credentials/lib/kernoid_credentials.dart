// SPDX-License-Identifier: MIT
/// Digital credentials in an app on kernoid (KPR 0022, 11): receiving them from an issuer's offer, keeping them sealed
/// on the device, and answering a verifier's request with only what it asks for. It works without an account.
library;

import 'package:flutter/widgets.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_ui/ui.dart' show KIcons;

import 'credentials.dart';
import 'l10n/credentials_text.dart';

export 'credentials.dart' show CredentialsPage;

/// Credentials on this device.
class CredentialsFeature extends KFeature {
  /// [accessAnchors]: the certificates (DER) of the access certificate authorities whose verifiers the app answers
  /// (KPR 0022, 9.3). Without any, every request is refused.
  const CredentialsFeature({this.accessAnchors = const []});

  final List<List<int>> accessAnchors;

  @override
  String get id => 'credentials';

  @override
  IconData get icon => KIcons.badgeCheck;

  @override
  String label(AppLocalizations l) => l.credentialsText.credentials;

  @override
  bool offeredBy(Kernoid account) => true;

  @override
  bool get onDevice => true;

  @override
  Widget pageOnDevice() => CredentialsPage(accessAnchors: accessAnchors);

  @override
  Widget page(Kernoid account) => CredentialsPage(accessAnchors: accessAnchors);
}
