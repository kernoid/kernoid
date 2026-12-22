// SPDX-License-Identifier: MIT
// Mail: JMAP for Mail (RFC 8621), and the principals data are shared with (RFC 9670).
import 'types.dart';

/// What the person may do with a mailbox.
extension type MailboxRights(Json json) implements Json {
  /// See its emails.
  bool get mayReadItems => json['mayReadItems'] == true;

  /// Put emails into it.
  bool get mayAddItems => json['mayAddItems'] == true;

  /// Take emails out of it.
  bool get mayRemoveItems => json['mayRemoveItems'] == true;

  /// Make mailboxes in it.
  bool get mayCreateChild => json['mayCreateChild'] == true;

  /// Rename it.
  bool get mayRename => json['mayRename'] == true;

  /// Destroy it.
  bool get mayDelete => json['mayDelete'] == true;
}

/// A mailbox: a folder for emails.
extension type Mailbox(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<Mailbox>('Mailbox', mailCapability);

  /// A new mailbox; [parentId] null is the top.
  Mailbox.draft({required String name, Id? parentId, Json more = const {}})
    : this(given({'name': name, 'parentId': parentId}, more));

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// The mailbox it is in; null at the top.
  Id? get parentId => json['parentId'] as Id?;

  /// `inbox`, `drafts`, `sent`, `trash`, `junk`, `archive`, or none.
  String? get role => json['role'] as String?;

  /// Its place among its siblings.
  int get sortOrder => (json['sortOrder'] as num? ?? 0).toInt();

  /// How many emails are in it.
  int get totalEmails => (json['totalEmails'] as num? ?? 0).toInt();

  /// How many of them are unread.
  int get unreadEmails => (json['unreadEmails'] as num? ?? 0).toInt();

  /// What the person may do with it.
  MailboxRights get myRights => MailboxRights(json['myRights'] as Json? ?? const {});
}

/// A name and an address.
extension type EmailAddress._(Json json) implements Json {
  /// An address, with the name it goes by.
  EmailAddress(String email, [String? name]) : this._({'email': email, 'name': name});

  /// The name.
  String? get name => json['name'] as String?;

  /// The address.
  String get email => json['email']! as String;
}

/// A part of an email: a text, an attachment, or several parts.
extension type EmailBodyPart(Json json) implements Json {
  /// Names the part in `bodyValues`.
  String? get partId => json['partId'] as String?;

  /// Its data, for `JmapClient.download`.
  Id? get blobId => json['blobId'] as Id?;

  /// Its bytes.
  int get size => (json['size'] as num? ?? 0).toInt();

  /// The file name.
  String? get name => json['name'] as String?;

  /// `text/plain`.
  String? get mediaType => json['type'] as String?;
}

/// An email. Ask only for the properties you show: the others are not in the object.
extension type Email(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<Email>('Email', mailCapability, queried: true);

  /// A new email with a text, in [mailboxIds] – the drafts, to be sent with an [EmailSubmission]. HTML and attachments
  /// go into [more] as RFC 8621, 4.6 has them.
  Email.draft({
    required Set<Id> mailboxIds,
    required List<EmailAddress> from,
    List<EmailAddress>? to,
    List<EmailAddress>? cc,
    List<EmailAddress>? bcc,
    String? subject,
    String text = '',
    Set<String> keywords = const {r'$draft', r'$seen'},
    List<String>? inReplyTo,
    List<String>? references,
    Json more = const {},
  }) : this(
         given({
           'mailboxIds': asSet(mailboxIds),
           'keywords': asSet(keywords),
           'from': from,
           'to': to,
           'cc': cc,
           'bcc': bcc,
           'subject': subject,
           'inReplyTo': inReplyTo,
           'references': references,
           'textBody': [
             {'partId': 'text', 'type': 'text/plain'},
           ],
           'bodyValues': {
             'text': {'value': text},
           },
         }, more),
       );

  /// The whole message, for `JmapClient.download`.
  Id? get blobId => json['blobId'] as Id?;

  /// The conversation it belongs to.
  Id? get threadId => json['threadId'] as Id?;

  /// The mailboxes it is in.
  Set<Id> get mailboxIds => setOf(json['mailboxIds']);

  /// `$seen`, `$flagged`, `$answered`, `$draft` …
  Set<String> get keywords => setOf(json['keywords']);

  /// When it came in.
  DateTime? get receivedAt => DateTime.tryParse(json['receivedAt'] as String? ?? '');

  /// When it was sent, as the sender says.
  DateTime? get sentAt => DateTime.tryParse(json['sentAt'] as String? ?? '');

  /// The subject.
  String get subject => json['subject'] as String? ?? '';

  /// Who wrote it.
  List<EmailAddress> get from => _addresses('from');

  /// To whom.
  List<EmailAddress> get to => _addresses('to');

  /// Who got a copy.
  List<EmailAddress> get cc => _addresses('cc');

  /// Where an answer goes, if not to [from].
  List<EmailAddress> get replyTo => _addresses('replyTo');

  /// Its `Message-ID`, for an answer's `inReplyTo`.
  List<String> get messageId => strings(json['messageId']);

  /// The beginning of its text.
  String get preview => json['preview'] as String? ?? '';

  /// Whether something is attached.
  bool get hasAttachment => json['hasAttachment'] == true;

  /// The attachments.
  List<EmailBodyPart> get attachments => _parts('attachments');

  /// The text, if it was asked for: the properties `textBody` and `bodyValues` with the argument
  /// `fetchTextBodyValues: true`.
  String get text => _values('textBody');

  /// The HTML, if it was asked for (`htmlBody`, `bodyValues`, `fetchHTMLBodyValues: true`). It is the sender's: never
  /// show it without cleaning it.
  String get html => _values('htmlBody');

  List<EmailAddress> _addresses(String name) => (json[name] as List? ?? const []).cast<Json>().cast<EmailAddress>();

  List<EmailBodyPart> _parts(String name) => (json[name] as List? ?? const []).cast<Json>().cast<EmailBodyPart>();

  String _values(String name) {
    final values = mapOf<Json>(json['bodyValues']);
    return [for (final part in _parts(name)) ?values[part.partId]?['value']].join('\n');
  }
}

/// Which emails an `Email/query` finds.
extension type EmailFilter._(Filter json) implements Filter {
  /// Emails that meet all of these.
  EmailFilter({
    Id? inMailbox,
    DateTime? after,
    DateTime? before,
    String? hasKeyword,
    String? notKeyword,
    bool? hasAttachment,
    String? text,
    String? from,
    String? to,
    String? subject,
    String? body,
    Json more = const {},
  }) : this._(
         Filter(
           given({
             'inMailbox': inMailbox,
             'after': after == null ? null : utcDate(after),
             'before': before == null ? null : utcDate(before),
             'hasKeyword': hasKeyword,
             'notKeyword': notKeyword,
             'hasAttachment': hasAttachment,
             'text': text,
             'from': from,
             'to': to,
             'subject': subject,
             'body': body,
           }, more),
         ),
       );
}

/// A conversation.
extension type EmailThread(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<EmailThread>('Thread', mailCapability);

  /// Its emails, oldest first.
  List<Id> get emailIds => strings(json['emailIds']);
}

/// An address the account sends as.
extension type Identity(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<Identity>('Identity', submissionCapability);

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// The address.
  String get email => json['email']! as String;

  /// What to put under a text.
  String get textSignature => json['textSignature'] as String? ?? '';
}

/// An email on its way out.
extension type EmailSubmission(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<EmailSubmission>('EmailSubmission', submissionCapability);

  /// Sends the email [emailId] as [identityId]. The argument `onSuccessUpdateEmail` of `/set` moves it out of the
  /// drafts once it is sent.
  EmailSubmission.draft({required Id identityId, required Id emailId, Json more = const {}})
    : this(given({'identityId': identityId, 'emailId': emailId}, more));

  /// The email.
  Id get emailId => json['emailId']! as Id;

  /// `pending`, `final`, `canceled`.
  String get undoStatus => json['undoStatus'] as String? ?? 'final';
}

/// A person, group or thing something may be shared with.
extension type Principal(Json json) implements JmapObject {
  /// The data type.
  static const type = DataType<Principal>('Principal', principalsCapability);

  /// `individual`, `group`, `resource`, `location`, `other`.
  String get kind => json['type']! as String;

  /// The name.
  String get name => json['name'] as String? ?? '';

  /// The address.
  String? get email => json['email'] as String?;
}
