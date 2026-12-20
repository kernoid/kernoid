// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'credentials_localizations.dart';

// ignore_for_file: type=lint

/// The translations for German (`de`).
class CredentialsLocalizationsDe extends CredentialsLocalizations {
  CredentialsLocalizationsDe([String locale = 'de']) : super(locale);

  @override
  String get credentials => 'Nachweise';

  @override
  String get noCredentials =>
      'Noch keine Nachweise. Eine ausstellende Stelle gibt dir einen Link, um einen zu empfangen.';

  @override
  String get receive => 'Empfangen';

  @override
  String get receiveTitle => 'Nachweis empfangen';

  @override
  String get offerLink => 'Link des Angebots';

  @override
  String get transactionCode => 'Code, den dir die ausstellende Stelle geschickt hat';

  @override
  String get present => 'Anfrage beantworten';

  @override
  String get presentTitle => 'Anfrage beantworten';

  @override
  String get requestLink => 'Link der Anfrage';

  @override
  String asks(String verifier) {
    return '$verifier fragt nach:';
  }

  @override
  String get wouldShow => 'Gezeigt würde:';

  @override
  String get nothingAnswers => 'Keiner deiner Nachweise passt dazu.';

  @override
  String get share => 'Teilen';

  @override
  String get decline => 'Ablehnen';

  @override
  String get shared => 'Geteilt.';

  @override
  String get declined => 'Abgelehnt.';

  @override
  String get removeConfirm => 'Diesen Nachweis entfernen? Nur die ausstellende Stelle kann ihn neu ausstellen.';

  @override
  String get remove => 'Entfernen';

  @override
  String issuedBy(String issuer) {
    return 'Ausgestellt von $issuer';
  }

  @override
  String notOpened(String error) {
    return 'Die Nachweise dieses Geräts ließen sich nicht öffnen: $error';
  }
}
