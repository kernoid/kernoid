// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'contacts_localizations.dart';

// ignore_for_file: type=lint

/// The translations for German (`de`).
class ContactsLocalizationsDe extends ContactsLocalizations {
  ContactsLocalizationsDe([String locale = 'de']) : super(locale);

  @override
  String get contacts => 'Kontakte';

  @override
  String get searchContacts => 'Kontakte durchsuchen';

  @override
  String get noContacts => 'Keine Kontakte';

  @override
  String get emails => 'E-Mail';

  @override
  String get phones => 'Telefon';

  @override
  String get notes => 'Notizen';

  @override
  String get writeEmail => 'E-Mail schreiben';

  @override
  String get organization => 'Organisation';

  @override
  String get newContact => 'Neuer Kontakt';

  @override
  String get editContact => 'Kontakt ändern';

  @override
  String get addressBook => 'Adressbuch';

  @override
  String sharedBy(String name) {
    return 'geteilt von $name';
  }

  @override
  String lockedBooks(String names) {
    return '$names: Ende-zu-Ende-verschlüsselt. Die Kontakte erscheinen, sobald dein Schlüssel entsperrt ist.';
  }

  @override
  String notGivenBooks(String names) {
    return '$names: Ende-zu-Ende-verschlüsselt, und du hast den Schlüssel noch nicht bekommen.';
  }

  @override
  String get deleteContactConfirm => 'Diesen Kontakt löschen?';

  @override
  String get emailsField => 'E-Mail-Adressen';

  @override
  String get phonesField => 'Telefonnummern';

  @override
  String get note => 'Notiz';

  @override
  String get labelWork => 'Arbeit';

  @override
  String get labelPrivate => 'privat';

  @override
  String get labelMobile => 'Mobil';

  @override
  String get labelVoice => 'Sprache';

  @override
  String get labelText => 'SMS';

  @override
  String get labelVideo => 'Video';

  @override
  String get labelFax => 'Fax';

  @override
  String get labelPager => 'Pager';

  @override
  String get labelTextphone => 'Schreibtelefon';

  @override
  String get labels => 'Labels';

  @override
  String get addEmail => 'Adresse hinzufügen';

  @override
  String get addPhone => 'Nummer hinzufügen';
}
