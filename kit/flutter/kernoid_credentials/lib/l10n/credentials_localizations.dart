import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'credentials_localizations_de.dart';
import 'credentials_localizations_en.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of CredentialsLocalizations
/// returned by `CredentialsLocalizations.of(context)`.
///
/// Applications need to include `CredentialsLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/credentials_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: CredentialsLocalizations.localizationsDelegates,
///   supportedLocales: CredentialsLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the CredentialsLocalizations.supportedLocales
/// property.
abstract class CredentialsLocalizations {
  CredentialsLocalizations(String locale) : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static CredentialsLocalizations of(BuildContext context) {
    return Localizations.of<CredentialsLocalizations>(context, CredentialsLocalizations)!;
  }

  static const LocalizationsDelegate<CredentialsLocalizations> delegate = _CredentialsLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegate, GlobalCupertinoLocalizations.delegate,
  /// and GlobalWidgetsLocalizations.delegate.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates = <LocalizationsDelegate<dynamic>>[
    delegate,
    GlobalMaterialLocalizations.delegate,
    GlobalCupertinoLocalizations.delegate,
    GlobalWidgetsLocalizations.delegate,
  ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[Locale('de'), Locale('en')];

  /// No description provided for @credentials.
  ///
  /// In en, this message translates to:
  /// **'Credentials'**
  String get credentials;

  /// No description provided for @noCredentials.
  ///
  /// In en, this message translates to:
  /// **'No credentials yet. An issuer gives you a link to receive one.'**
  String get noCredentials;

  /// No description provided for @receive.
  ///
  /// In en, this message translates to:
  /// **'Receive'**
  String get receive;

  /// No description provided for @receiveTitle.
  ///
  /// In en, this message translates to:
  /// **'Receive a credential'**
  String get receiveTitle;

  /// No description provided for @offerLink.
  ///
  /// In en, this message translates to:
  /// **'Link of the offer'**
  String get offerLink;

  /// No description provided for @transactionCode.
  ///
  /// In en, this message translates to:
  /// **'Code the issuer sent you'**
  String get transactionCode;

  /// No description provided for @present.
  ///
  /// In en, this message translates to:
  /// **'Answer a request'**
  String get present;

  /// No description provided for @presentTitle.
  ///
  /// In en, this message translates to:
  /// **'Answer a request'**
  String get presentTitle;

  /// No description provided for @requestLink.
  ///
  /// In en, this message translates to:
  /// **'Link of the request'**
  String get requestLink;

  /// No description provided for @asks.
  ///
  /// In en, this message translates to:
  /// **'{verifier} asks for:'**
  String asks(String verifier);

  /// No description provided for @wouldShow.
  ///
  /// In en, this message translates to:
  /// **'This would be shown:'**
  String get wouldShow;

  /// No description provided for @nothingAnswers.
  ///
  /// In en, this message translates to:
  /// **'None of your credentials answers this.'**
  String get nothingAnswers;

  /// No description provided for @share.
  ///
  /// In en, this message translates to:
  /// **'Share'**
  String get share;

  /// No description provided for @decline.
  ///
  /// In en, this message translates to:
  /// **'Decline'**
  String get decline;

  /// No description provided for @shared.
  ///
  /// In en, this message translates to:
  /// **'Shared.'**
  String get shared;

  /// No description provided for @declined.
  ///
  /// In en, this message translates to:
  /// **'Declined.'**
  String get declined;

  /// No description provided for @removeConfirm.
  ///
  /// In en, this message translates to:
  /// **'Remove this credential? Only the issuer can give it again.'**
  String get removeConfirm;

  /// No description provided for @remove.
  ///
  /// In en, this message translates to:
  /// **'Remove'**
  String get remove;

  /// No description provided for @issuedBy.
  ///
  /// In en, this message translates to:
  /// **'Issued by {issuer}'**
  String issuedBy(String issuer);

  /// No description provided for @notOpened.
  ///
  /// In en, this message translates to:
  /// **'The credentials of this device could not be opened: {error}'**
  String notOpened(String error);
}

class _CredentialsLocalizationsDelegate extends LocalizationsDelegate<CredentialsLocalizations> {
  const _CredentialsLocalizationsDelegate();

  @override
  Future<CredentialsLocalizations> load(Locale locale) {
    return SynchronousFuture<CredentialsLocalizations>(lookupCredentialsLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) => <String>['de', 'en'].contains(locale.languageCode);

  @override
  bool shouldReload(_CredentialsLocalizationsDelegate old) => false;
}

CredentialsLocalizations lookupCredentialsLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'de':
      return CredentialsLocalizationsDe();
    case 'en':
      return CredentialsLocalizationsEn();
  }

  throw FlutterError(
    'CredentialsLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
