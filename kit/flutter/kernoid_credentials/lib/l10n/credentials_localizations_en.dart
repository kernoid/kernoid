// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'credentials_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class CredentialsLocalizationsEn extends CredentialsLocalizations {
  CredentialsLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get credentials => 'Credentials';

  @override
  String get noCredentials => 'No credentials yet. An issuer gives you a link to receive one.';

  @override
  String get receive => 'Receive';

  @override
  String get receiveTitle => 'Receive a credential';

  @override
  String get offerLink => 'Link of the offer';

  @override
  String get transactionCode => 'Code the issuer sent you';

  @override
  String get present => 'Answer a request';

  @override
  String get presentTitle => 'Answer a request';

  @override
  String get requestLink => 'Link of the request';

  @override
  String asks(String verifier) {
    return '$verifier asks for:';
  }

  @override
  String get wouldShow => 'This would be shown:';

  @override
  String get nothingAnswers => 'None of your credentials answers this.';

  @override
  String get share => 'Share';

  @override
  String get decline => 'Decline';

  @override
  String get shared => 'Shared.';

  @override
  String get declined => 'Declined.';

  @override
  String get removeConfirm => 'Remove this credential? Only the issuer can give it again.';

  @override
  String get remove => 'Remove';

  @override
  String issuedBy(String issuer) {
    return 'Issued by $issuer';
  }

  @override
  String notOpened(String error) {
    return 'The credentials of this device could not be opened: $error';
  }
}
