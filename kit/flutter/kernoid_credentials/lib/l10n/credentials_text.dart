// SPDX-License-Identifier: MIT
// The strings of kernoid_credentials alone, reached from the shared ones: `l.credentialsText.…` (KPR 0008, 18).

import 'dart:ui';

import 'package:kernoid_l10n/l10n/app_localizations.dart';

import 'credentials_localizations.dart';

export 'credentials_localizations.dart';

extension CredentialsText on AppLocalizations {
  /// This package's strings in the language of the shared ones.
  CredentialsLocalizations get credentialsText => lookupCredentialsLocalizations(Locale(localeName));
}
