// ignore: unused_import
import 'package:intl/intl.dart' as intl;

import 'contacts_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class ContactsLocalizationsEn extends ContactsLocalizations {
  ContactsLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get contacts => 'Contacts';

  @override
  String get searchContacts => 'Search contacts';

  @override
  String get noContacts => 'No contacts';

  @override
  String get emails => 'Email';

  @override
  String get phones => 'Phone';

  @override
  String get notes => 'Notes';

  @override
  String get writeEmail => 'Write email';

  @override
  String get organization => 'Organisation';

  @override
  String get newContact => 'New contact';

  @override
  String get editContact => 'Change contact';

  @override
  String get addressBook => 'Address book';

  @override
  String sharedBy(String name) {
    return 'shared by $name';
  }

  @override
  String lockedBooks(String names) {
    return '$names: end-to-end encrypted. Its contacts show once your key is unlocked.';
  }

  @override
  String notGivenBooks(String names) {
    return '$names: end-to-end encrypted, and you were not given the key yet.';
  }

  @override
  String get deleteContactConfirm => 'Delete this contact?';

  @override
  String get emailsField => 'Email addresses';

  @override
  String get phonesField => 'Phone numbers';

  @override
  String get note => 'Note';

  @override
  String get labelWork => 'work';

  @override
  String get labelPrivate => 'private';

  @override
  String get labelMobile => 'mobile';

  @override
  String get labelVoice => 'voice';

  @override
  String get labelText => 'text';

  @override
  String get labelVideo => 'video';

  @override
  String get labelFax => 'fax';

  @override
  String get labelPager => 'pager';

  @override
  String get labelTextphone => 'textphone';

  @override
  String get labels => 'Labels';

  @override
  String get addEmail => 'Add an address';

  @override
  String get addPhone => 'Add a number';
}
