// SPDX-License-Identifier: MIT
// Address books and contacts: JMAP for Contacts (RFC 9610) with JSContact (RFC 9553).
import 'types.dart';

/// What the person may do with an address book.
extension type AddressBookRights(Json json) implements Json {
  /// See its contacts.
  bool get mayRead => json['mayRead'] == true;

  /// Add, change and remove contacts.
  bool get mayWrite => json['mayWrite'] == true;

  /// Share it.
  bool get mayShare => json['mayShare'] == true;

  /// Destroy it.
  bool get mayDelete => json['mayDelete'] == true;
}

/// An address book.
extension type AddressBook(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<AddressBook>('AddressBook', contactsCapability);

  /// A new address book.
  AddressBook.draft({required String name, String? description, Json more = const {}})
    : this(given({'name': name, 'description': description}, more));

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// More about it.
  String? get description => json['description'] as String?;

  /// Where a new contact goes when nothing else says so.
  bool get isDefault => json['isDefault'] == true;

  /// What the person may do with it.
  AddressBookRights get myRights => AddressBookRights(json['myRights'] as Json? ?? const {});
}

/// A card: a person, a group, an organisation. What has no getter here – addresses, anniversaries, online services … –
/// is in the JSON as RFC 9553 has it.
extension type ContactCard(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<ContactCard>('ContactCard', contactsCapability, queried: true);

  /// A new card in the address book [addressBookId], with a full name, addresses and phone numbers.
  ContactCard.draft({
    required Id addressBookId,
    String? fullName,
    List<String>? emails,
    List<String>? phones,
    String? organization,
    String? note,
    Json more = const {},
  }) : this(
         given({
           'addressBookIds': {addressBookId: true},
           'name': fullName == null ? null : {'full': fullName},
           'emails': _numbered('e', 'address', emails),
           'phones': _numbered('p', 'number', phones),
           'organizations': _numbered('o', 'name', organization == null ? null : [organization]),
           'notes': _numbered('n', 'note', note == null ? null : [note]),
         }, more),
       );

  static Json? _numbered(String prefix, String property, List<String>? values) => values == null
      ? null
      : {
          for (final (index, value) in values.indexed) '$prefix${index + 1}': {property: value},
        };

  /// The address book it is in – on kernoid one.
  Set<Id> get addressBookIds => setOf(json['addressBookIds']);

  /// The same everywhere the card is copied to.
  String? get uid => json['uid'] as String?;

  /// `individual`, `group`, `org` …
  String get kind => json['kind'] as String? ?? 'individual';

  /// The name as one text: written so, or put together from its parts.
  String get fullName {
    final name = json['name'] as Json? ?? const {};
    if (name['full'] case final String full) return full;
    final parts = (name['components'] as List? ?? const []).cast<Json>();
    return [
      for (final part in parts)
        if (part['kind'] != 'separator') part['value'],
    ].join(' ');
  }

  /// Its photo: at a `uri`, or – to download – a `blobId`. An upload becomes one with
  /// `{'media': {'p': {'@type': 'Media', 'kind': 'photo', 'blobId': uploaded.blobId, 'mediaType': uploaded.type}}}`.
  Json? get photo => mapOf<Json>(json['media']).values.where((one) => one['kind'] == 'photo').firstOrNull;

  /// The mail addresses.
  List<String> get emails => [for (final one in mapOf<Json>(json['emails']).values) one['address']! as String];

  /// The phone numbers.
  List<String> get phones => [for (final one in mapOf<Json>(json['phones']).values) one['number']! as String];
}

/// Which cards a `ContactCard/query` finds.
extension type ContactCardFilter._(Filter json) implements Filter {
  /// Cards that meet all of these.
  ContactCardFilter({Id? inAddressBook, String? uid, String? email, String? name, String? text, Json more = const {}})
    : this._(
        Filter(given({'inAddressBook': inAddressBook, 'uid': uid, 'email': email, 'name': name, 'text': text}, more)),
      );
}
