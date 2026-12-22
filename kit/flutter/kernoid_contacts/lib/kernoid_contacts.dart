// SPDX-License-Identifier: MIT
/// Contacts in an app on kernoid (KPR 0008, 18): address books, contacts, writing to them.
library;

import 'package:flutter/widgets.dart';
import 'package:kernoid_bridge/kernoid_bridge.dart';
import 'package:kernoid_l10n/l10n/app_localizations.dart';
import 'package:kernoid_shell/kernoid_shell.dart';
import 'package:kernoid_ui/ui.dart' show KIcons;

import 'contacts.dart';
import 'l10n/contacts_text.dart';

/// Contacts, where the server offers them.
class ContactsFeature extends KFeature {
  const ContactsFeature();

  @override
  String get id => 'contacts';

  @override
  IconData get icon => KIcons.bookUser;

  @override
  String label(AppLocalizations l) => l.contactsText.contacts;

  @override
  bool offeredBy(Kernoid account) => account.offers(capability: KCapability.contacts);

  @override
  Widget page(Kernoid account) => ContactsPage(account: account);
}
