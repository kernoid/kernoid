// SPDX-License-Identifier: AGPL-3.0-or-later
// The texts of the login UI in English, German and Polish. The English text is the key; the language is the browser's
// first one kernoid knows (`?lang=de`, `?lang=pl` or `?lang=en` overrides it). Placeholders are written `{name}`;
// `{product}` is kernoid, or the program it is built into.

import { product } from "../../brand.js";

export type Lang = "en" | "de" | "pl";

const de = {
  "Loading…": "Wird geladen …",
  Licences: "Lizenzen",
  // Frame and errors
  "Log in – {product}": "Anmelden – {product}",
  "Your account – {product}": "Ihr Konto – {product}",
  "Something went wrong": "Etwas ist schiefgegangen",
  "Login failed": "Anmeldung fehlgeschlagen",
  "The login could not be completed.": "Die Anmeldung konnte nicht abgeschlossen werden.",
  "Try again": "Erneut versuchen",
  "The passkey was not used.": "Der Passkey wurde nicht verwendet.",
  "Too many failed attempts – try again in one minute.": "Zu viele Fehlversuche – versuchen Sie es in einer Minute erneut.",
  "Too many failed attempts – try again in {minutes} minutes.":
    "Zu viele Fehlversuche – versuchen Sie es in {minutes} Minuten erneut.",
  "{product} cannot be reached right now.": "{product} ist gerade nicht erreichbar.",
  "The address or the password is wrong.": "Adresse oder Passwort ist falsch.",
  "The code is not valid or was used already.": "Der Code ist ungültig oder wurde schon verwendet.",
  "The passkey was not accepted.": "Der Passkey wurde nicht angenommen.",
  "The account is deactivated.": "Das Konto ist deaktiviert.",
  "The session is not valid.": "Die Sitzung ist nicht gültig.",
  "This needs a login with a second factor.": "Dafür ist eine Anmeldung mit zweitem Faktor nötig.",
  "Log in again to do this.": "Melden Sie sich dafür erneut an.",
  "You cannot register here.": "Hier können Sie sich nicht registrieren.",
  "Usernames are not used here.": "Benutzernamen werden hier nicht verwendet.",
  "There is an account with this address already.": "Es gibt schon ein Konto mit dieser Adresse.",
  "This passkey is set up already.": "Dieser Passkey ist schon eingerichtet.",
  "The account has no passkey.": "Das Konto hat keinen Passkey.",
  "This was too much at once – try again later.": "Das war zu viel auf einmal – versuchen Sie es später erneut.",
  "A password has at least {count} characters.": "Ein Passwort hat mindestens {count} Zeichen.",
  "Passkeys cannot be used here.": "Passkeys können hier nicht verwendet werden.",
  "This device has a passkey for the account already.": "Dieses Gerät hat schon einen Passkey für das Konto.",
  "Log out – {product}": "Abmelden – {product}",
  "Log out?": "Abmelden?",
  "You are logged in as {name}. Logging out ends this for every application you opened with it.":
    "Sie sind als {name} angemeldet. Mit dem Abmelden endet das für alle Anwendungen, die Sie damit geöffnet haben.",
  "Stay logged in": "Angemeldet bleiben",
  "Logged out – {product}": "Abgemeldet – {product}",
  "You are logged out": "Sie sind abgemeldet",
  "You can close this page now.": "Sie können diese Seite jetzt schließen.",

  // Logging in
  "Log in": "Anmelden",
  "Log in with a passkey": "Mit Passkey anmelden",
  "Continue": "Weiter",
  "Email address": "E-Mail-Adresse",
  "Password": "Passwort",
  "Cancel": "Abbrechen",
  "or": "oder",
  "Use another address": "Andere Adresse verwenden",
  "Email address or username": "E-Mail-Adresse oder Benutzername",
  "Continue with {provider}": "Weiter mit {provider}",
  "Create an account": "Konto anlegen",

  // A new password
  "Forgot your password?": "Passwort vergessen?",
  "Set a new password": "Neues Passwort festlegen",
  "We send a link to the confirmed contact address of your account.": "Wir schicken einen Link an die bestätigte Kontaktadresse Ihres Kontos.",
  "Send the link": "Link schicken",
  "If the account may set a new password by itself, a link is on its way to its contact address. It is good for 30 minutes.":
    "Wenn für das Konto ein neues Passwort festgelegt werden darf, ist ein Link an seine Kontaktadresse unterwegs. Er gilt 30 Minuten.",
  "No message? Then ask your administrator for a new password.": "Keine Nachricht? Dann bitten Sie Ihre Administration um ein neues Passwort.",

  // A one-time link to set the password
  "Set your password – {product}": "Passwort festlegen – {product}",
  "Set your password": "Passwort festlegen",
  "At least 12 characters. You log in with it from now on.":
    "Mindestens 12 Zeichen. Damit melden Sie sich ab jetzt an.",
  "Set the password": "Passwort festlegen",
  "New password again": "Neues Passwort wiederholen",
  "The two passwords are not the same.": "Die beiden Passwörter stimmen nicht überein.",
  "This link is not valid": "Dieser Link ist nicht gültig",
  "It was used already or is too old. Ask for a new one.":
    "Er wurde schon verwendet oder ist zu alt. Fordern Sie einen neuen an.",

  // Registering and linking
  "Create an account – {product}": "Konto anlegen – {product}",
  "Registering is not possible here.": "Hier ist keine Registrierung möglich.",
  "Back to logging in": "Zurück zur Anmeldung",
  "Your own address": "Eigene Adresse",
  "Your own address (optional)": "Eigene Adresse (optional)",
  "Username (optional)": "Benutzername (optional)",
  "Confirm your email address": "E-Mail-Adresse bestätigen",
  "We sent a code to {email}.": "Wir haben einen Code an {email} geschickt.",
  "Code": "Code",
  "Create the account": "Konto anlegen",
  "Link {provider}?": "{provider} verknüpfen?",
  "There is an account with {email} already. Log in to it to sign in with {provider} from now on.":
    "Es gibt schon ein Konto mit {email}. Melden Sie sich dort an, um sich künftig auch mit {provider} anzumelden.",
  "Log in and link": "Anmelden und verknüpfen",
  "Create a separate account": "Getrenntes Konto anlegen",
  "Other logins": "Weitere Anmeldungen",
  "Log in to this account with another provider as well.": "Melden Sie sich bei diesem Konto auch über einen anderen Anbieter an.",
  "Link {provider}": "{provider} verknüpfen",
  "Back": "Zurück",

  // Second factors
  "Use a recovery code": "Wiederherstellungscode verwenden",
  "Recovery code": "Wiederherstellungscode",
  "Confirm it is you": "Bestätigen Sie, dass Sie es sind",
  "This login needs a second factor.": "Diese Anmeldung braucht einen zweiten Faktor.",
  "Code from your authenticator app": "Code aus Ihrer Authenticator-App",
  "Use a passkey": "Passkey verwenden",
  "Set up a second factor": "Zweiten Faktor einrichten",
  "You need a second factor to continue. Set one up now.": "Zum Fortfahren brauchen Sie einen zweiten Faktor. Richten Sie jetzt einen ein.",
  "Your organisation requires a second factor. Until {date} you can log in without one.":
    "Ihre Organisation verlangt einen zweiten Faktor. Bis zum {date} können Sie sich noch ohne anmelden.",
  "Set it up now": "Jetzt einrichten",
  "Later": "Später",
  "Create a passkey": "Passkey erstellen",
  "Use an authenticator app": "Authenticator-App verwenden",
  "Authenticator app": "Authenticator-App",
  "Scan this code with your authenticator app, open the link on this device, or type in the key:":
    "Scannen Sie diesen Code mit Ihrer Authenticator-App, öffnen Sie den Link auf diesem Gerät oder geben Sie den Schlüssel ein:",
  "QR code for the authenticator app": "QR-Code für die Authenticator-App",
  "Open in authenticator app": "In der Authenticator-App öffnen",
  "Key": "Schlüssel",
  "Confirm": "Bestätigen",
  "Code shown by the app": "Code aus der App",
  "Recovery codes": "Wiederherstellungscodes",
  "If you lose your devices, each of these codes lets you log in once. Keep them somewhere safe – they are shown only now.":
    "Falls Sie Ihre Geräte verlieren, ermöglicht jeder dieser Codes eine Anmeldung. Bewahren Sie sie sicher auf – sie werden nur jetzt angezeigt.",
  "I have saved them": "Ich habe sie gespeichert",
  "Passkey on {platform}": "Passkey auf {platform}",
  "this device": "diesem Gerät",

  // Answering an application
  "This login has expired": "Diese Anmeldung ist abgelaufen",
  "Go back to the application and start again.": "Gehen Sie zurück zur Anwendung und beginnen Sie neu.",
  "Log in again to set up a second factor.": "Melden Sie sich erneut an, um einen zweiten Faktor einzurichten.",
  "{application} asks you to log in again.": "{application} bittet Sie, sich erneut anzumelden.",
  "Log in to continue to {application}.": "Melden Sie sich an, um zu {application} zu gelangen.",
  // A device's login (RFC 8628)
  "Use your mail, calendars, contacts and files": "Ihre E-Mails, Kalender, Kontakte und Dateien nutzen",
  "Use your tasks and task lists": "Ihre Aufgaben und Aufgabenlisten nutzen",
  "Log in a device": "Gerät anmelden",

  // Digital credentials
  "Log in with {name}": "Mit {name} anmelden",
  "No wallet answered through the browser. Use a wallet on this device or on your phone.":
    "Über den Browser hat keine Wallet geantwortet. Nutzen Sie eine Wallet auf diesem Gerät oder auf Ihrem Telefon.",
  "Open the wallet on this device": "Wallet auf diesem Gerät öffnen",
  "Or scan this code with the wallet on your phone:": "Oder scannen Sie diesen Code mit der Wallet auf Ihrem Telefon:",
  "QR code for the wallet": "QR-Code für die Wallet",
  "This page goes on by itself once the wallet answered.": "Diese Seite geht von selbst weiter, sobald die Wallet geantwortet hat.",
  "The wallet's credential was not accepted.": "Der Nachweis aus der Wallet wurde nicht angenommen.",
  "The wallet's answer does not belong to a login started in this browser.":
    "Die Antwort der Wallet gehört zu keiner Anmeldung, die in diesem Browser begonnen wurde.",
  "This credential is not linked to an account. Log in another way and link it on your account page.":
    "Dieser Nachweis ist mit keinem Konto verknüpft. Melden Sie sich anders an und verknüpfen Sie ihn auf Ihrer Kontoseite.",
  "This request has expired": "Diese Anfrage ist abgelaufen",
  "Go back to your wallet and start again.": "Gehen Sie zurück zu Ihrer Wallet und beginnen Sie erneut.",
  "Add to your wallet?": "Zur Wallet hinzufügen?",
  "A wallet asks for your credential “{title}” from {tenant}.": "Eine Wallet fragt nach Ihrem Nachweis „{title}“ von {tenant}.",
  "A wallet calling itself “{wallet}” asks for your credential “{title}” from {tenant}. Only agree if you started this in your own wallet.":
    "Eine Wallet, die sich „{wallet}“ nennt, fragt nach Ihrem Nachweis „{title}“ von {tenant}. Stimmen Sie nur zu, wenn Sie das in Ihrer eigenen Wallet begonnen haben.",
  "Logged in as {address}.": "Angemeldet als {address}.",
  "Add to wallet": "Zur Wallet hinzufügen",
  "Decline": "Ablehnen",
  "Log in to add your credential to your wallet.": "Melden Sie sich an, um Ihren Nachweis zur Wallet hinzuzufügen.",
  "Enter the code your device shows. Only enter a code from a device you are using yourself.":
    "Geben Sie den Code ein, den Ihr Gerät zeigt. Geben Sie nur Codes von Geräten ein, die Sie selbst benutzen.",
  "This code is not valid. Check it on your device, or start the login there again.":
    "Dieser Code ist ungültig. Prüfen Sie ihn auf Ihrem Gerät oder starten Sie die Anmeldung dort neu.",
  "Log in to connect your device.": "Melden Sie sich an, um Ihr Gerät zu verbinden.",
  "Your device is logged in": "Ihr Gerät ist angemeldet",
  "You can go back to your device now.": "Sie können jetzt zu Ihrem Gerät zurückkehren.",
  "Login declined": "Anmeldung abgelehnt",
  "Your device was not logged in.": "Ihr Gerät wurde nicht angemeldet.",
  "Continue to {application}": "Weiter zu {application}",
  "You are logged in as {name} ({address}).": "Sie sind angemeldet als {name} ({address}).",
  "Continue as {name}": "Weiter als {name}",
  "{application} on this device gets lasting access to {access}.": "{application} auf diesem Gerät erhält dauerhaft Zugriff auf {access}.",
  "{application} on this device gets access to {access}.": "{application} auf diesem Gerät erhält Zugriff auf {access}.",
  "your mail, calendars, contacts and files": "Ihre E-Mails, Kalender, Kontakte und Dateien",
  "your mail": "Ihre E-Mails",
  "your tasks": "Ihre Aufgaben",
  "your name and email address": "Ihren Namen und Ihre E-Mail-Adresse",
  "This server cannot check whether the program really is {application}.": "Dieser Server kann nicht prüfen, ob das Programm wirklich {application} ist.",
  "Only continue if you started this login yourself.": "Fahren Sie nur fort, wenn Sie diese Anmeldung selbst begonnen haben.",
  "Use another account": "Anderes Konto verwenden",
  "Know who you are": "Wissen, wer Sie sind",
  "See your name": "Ihren Namen sehen",
  "See your email address": "Ihre E-Mail-Adresse sehen",
  "Stay connected while you are not logged in": "Verbunden bleiben, während Sie nicht angemeldet sind",
  "Read and send your email (IMAP, SMTP)": "Ihre E-Mails lesen und senden (IMAP, SMTP)",
  "See your roles in this application": "Ihre Rollen in dieser Anwendung sehen",
  "“{name}”": "„{name}“",
  "The application also asks for {names}. This server does not know what that means.":
    "Die Anwendung verlangt außerdem {names}. Was das bedeutet, weiß dieser Server nicht.",
  "The application also asks for {names} and {count} more. This server does not know what that means.":
    "Die Anwendung verlangt außerdem {names} und {count} weitere. Was das bedeutet, weiß dieser Server nicht.",
  "This login was not started in this browser, or it has expired. Please start again.": "Diese Anmeldung wurde nicht in diesem Browser begonnen oder ist abgelaufen. Bitte beginnen Sie von vorn.",
  "The login was cancelled.": "Die Anmeldung wurde abgebrochen.",
  "The identity provider refused the login.": "Der Anmeldedienst hat die Anmeldung abgelehnt.",
  "The identity provider's answer is incomplete.": "Die Antwort des Anmeldedienstes ist unvollständig.",
  "The identity provider's answer was not accepted.": "Die Antwort des Anmeldedienstes wurde nicht angenommen.",
  "The identity provider could not be reached or answered unexpectedly.": "Der Anmeldedienst war nicht erreichbar oder hat unerwartet geantwortet.",
  "The identity provider's answer does not name its issuer (iss, RFC 9207), although the provider announces that it does. An administrator can correct this at the provider – in Keycloak by switching off “Exclude Issuer From Authentication Response” for this client.":
    "Die Antwort des Anmeldedienstes nennt ihren Aussteller nicht (iss, RFC 9207), obwohl er das ankündigt. Seine Administration kann das beheben – in Keycloak, indem sie für diesen Client „Exclude Issuer From Authentication Response“ abschaltet.",
  "The identity provider is switched off.": "Der Anmeldedienst ist abgeschaltet.",
  "This login is linked to another account already.": "Diese Anmeldung ist schon mit einem anderen Konto verknüpft.",
  "There is no kernoid account for this login. Ask your administrator.": "Zu dieser Anmeldung gibt es hier kein Konto. Fragen Sie Ihre Administration.",
  "Log in to the account with this address to link it.": "Melden Sie sich mit dem Konto dieser Adresse an, um es zu verknüpfen.",
  "This login was started to link it to an account.": "Diese Anmeldung wurde begonnen, um sie mit einem Konto zu verknüpfen.",
  "Allow {application}?": "{application} erlauben?",
  "{application} asks to:": "{application} möchte:",
  "You can withdraw this on your account page at any time.":
    "Sie können das jederzeit auf Ihrer Kontoseite widerrufen.",
  "Allow": "Erlauben",
  "Not allowed": "Nicht erlaubt",
  "This account may not use {application}.": "Dieses Konto darf {application} nicht verwenden.",
  "Back to the application": "Zurück zur Anwendung",

  // The account page
  "Name": "Name",
  "Save": "Speichern",
  "Display name": "Anzeigename",
  "Saved.": "Gespeichert.",
  "Change password": "Passwort ändern",
  "Current password": "Aktuelles Passwort",
  "New password": "Neues Passwort",
  "Password changed – your other sessions have ended.": "Passwort geändert – Ihre anderen Sitzungen wurden beendet.",
  "Remove the authenticator app": "Authenticator-App entfernen",
  "The authenticator app was removed.": "Die Authenticator-App wurde entfernt.",
  "Set up an authenticator app": "Authenticator-App einrichten",
  "The authenticator app is set up.": "Die Authenticator-App ist eingerichtet.",
  "Passkeys": "Passkeys",
  "Remove": "Entfernen",
  "The passkey was removed.": "Der Passkey wurde entfernt.",
  " – last used {date}": " – zuletzt verwendet {date}",
  "never": "nie",
  "No passkeys yet.": "Noch keine Passkeys.",
  "The passkey was created.": "Der Passkey wurde erstellt.",
  "{count} left.": "{count} übrig.",
  "Make new recovery codes": "Neue Wiederherstellungscodes erstellen",
  "Applications": "Anwendungen",
  "You have not allowed any application anything yet.": "Sie haben noch keiner Anwendung etwas erlaubt.",
  " – since {date}": " – seit {date}",
  " – also while you are not logged in, since {date}": " – auch während Sie nicht angemeldet sind, seit {date}",
  "Withdraw": "Widerrufen",
  "{application} no longer has access.": "{application} hat keinen Zugriff mehr.",
  "Sessions": "Sitzungen",
  "This browser": "Dieser Browser",
  "Unknown device": "Unbekanntes Gerät",
  "End": "Beenden",
  "The session has ended.": "Die Sitzung wurde beendet.",
  "Log out": "Abmelden",
  "You are logged out.": "Sie sind abgemeldet.",
} as const;

export type Key = keyof typeof de;

const pl: Record<Key, string> = {
  "Loading…": "Ładowanie…",
  Licences: "Licencje",
  // Frame and errors
  "Log in – {product}": "Logowanie – {product}",
  "Your account – {product}": "Twoje konto – {product}",
  "Something went wrong": "Coś poszło nie tak",
  "Login failed": "Logowanie nie powiodło się",
  "The login could not be completed.": "Nie udało się dokończyć logowania.",
  "Try again": "Spróbuj ponownie",
  "The passkey was not used.": "Nie użyto klucza dostępu.",
  "Too many failed attempts – try again in one minute.": "Zbyt wiele nieudanych prób – spróbuj ponownie za minutę.",
  "Too many failed attempts – try again in {minutes} minutes.":
    "Zbyt wiele nieudanych prób – spróbuj ponownie za {minutes} min.",
  "{product} cannot be reached right now.": "{product} jest teraz nieosiągalny.",
  "The address or the password is wrong.": "Nieprawidłowy adres lub hasło.",
  "The code is not valid or was used already.": "Kod jest nieprawidłowy lub został już użyty.",
  "The passkey was not accepted.": "Klucz dostępu nie został zaakceptowany.",
  "The account is deactivated.": "Konto jest dezaktywowane.",
  "The session is not valid.": "Sesja jest nieprawidłowa.",
  "This needs a login with a second factor.": "Ta czynność wymaga logowania z weryfikacją dwuetapową.",
  "Log in again to do this.": "Zaloguj się ponownie, aby to zrobić.",
  "You cannot register here.": "Rejestracja nie jest tu dostępna.",
  "Usernames are not used here.": "Nazwy użytkowników nie są tu używane.",
  "There is an account with this address already.": "Istnieje już konto z tym adresem.",
  "This passkey is set up already.": "Ten klucz dostępu jest już skonfigurowany.",
  "The account has no passkey.": "To konto nie ma klucza dostępu.",
  "This was too much at once – try again later.": "Zbyt wiele żądań naraz – spróbuj ponownie później.",
  "A password has at least {count} characters.": "Hasło musi mieć co najmniej {count} znaków.",
  "Passkeys cannot be used here.": "Nie można tu używać kluczy dostępu.",
  "This device has a passkey for the account already.": "To urządzenie ma już klucz dostępu do tego konta.",
  "Log out – {product}": "Wylogowanie – {product}",
  "Log out?": "Wylogować się?",
  "You are logged in as {name}. Logging out ends this for every application you opened with it.":
    "Jesteś zalogowany jako {name}. Wylogowanie zakończy sesję we wszystkich otwartych za jego pomocą aplikacjach.",
  "Stay logged in": "Pozostań zalogowany",
  "Logged out – {product}": "Wylogowano – {product}",
  "You are logged out": "Wylogowano",
  "You can close this page now.": "Możesz teraz zamknąć tę stronę.",

  // Logging in
  "Log in": "Zaloguj się",
  "Log in with a passkey": "Zaloguj się kluczem dostępu",
  "Continue": "Dalej",
  "Email address": "Adres e-mail",
  "Password": "Hasło",
  "Cancel": "Anuluj",
  "or": "lub",
  "Use another address": "Użyj innego adresu",
  "Email address or username": "Adres e-mail lub nazwa użytkownika",
  "Continue with {provider}": "Kontynuuj z {provider}",
  "Create an account": "Utwórz konto",

  // A new password
  "Forgot your password?": "Nie pamiętasz hasła?",
  "Set a new password": "Ustaw nowe hasło",
  "We send a link to the confirmed contact address of your account.":
    "Wyślemy link na potwierdzony adres kontaktowy Twojego konta.",
  "Send the link": "Wyślij link",
  "If the account may set a new password by itself, a link is on its way to its contact address. It is good for 30 minutes.":
    "Jeśli konto może samodzielnie ustawić nowe hasło, link jest już w drodze na jego adres kontaktowy. Jest ważny przez 30 minut.",
  "No message? Then ask your administrator for a new password.":
    "Brak wiadomości? Poproś administratora o nowe hasło.",

  // A one-time link to set the password
  "Set your password – {product}": "Ustaw hasło – {product}",
  "Set your password": "Ustaw hasło",
  "At least 12 characters. You log in with it from now on.":
    "Co najmniej 12 znaków. Od teraz będziesz się nim logować.",
  "Set the password": "Ustaw hasło",
  "New password again": "Powtórz nowe hasło",
  "The two passwords are not the same.": "Hasła nie są takie same.",
  "This link is not valid": "Ten link jest nieprawidłowy",
  "It was used already or is too old. Ask for a new one.":
    "Został już użyty lub wygasł. Poproś o nowy.",

  // Registering and linking
  "Create an account – {product}": "Utwórz konto – {product}",
  "Registering is not possible here.": "Rejestracja nie jest tu możliwa.",
  "Back to logging in": "Powrót do logowania",
  "Your own address": "Własny adres",
  "Your own address (optional)": "Własny adres (opcjonalnie)",
  "Username (optional)": "Nazwa użytkownika (opcjonalnie)",
  "Confirm your email address": "Potwierdź adres e-mail",
  "We sent a code to {email}.": "Wysłaliśmy kod na adres {email}.",
  "Code": "Kod",
  "Create the account": "Utwórz konto",
  "Link {provider}?": "Połączyć z {provider}?",
  "There is an account with {email} already. Log in to it to sign in with {provider} from now on.":
    "Istnieje już konto z adresem {email}. Zaloguj się do niego, aby od teraz móc logować się również przez {provider}.",
  "Log in and link": "Zaloguj się i połącz",
  "Create a separate account": "Utwórz osobne konto",
  "Other logins": "Inne sposoby logowania",
  "Log in to this account with another provider as well.":
    "Loguj się do tego konta także przez innego dostawcę.",
  "Link {provider}": "Połącz z {provider}",
  "Back": "Wstecz",

  // Second factors
  "Use a recovery code": "Użyj kodu zapasowego",
  "Recovery code": "Kod zapasowy",
  "Confirm it is you": "Potwierdź, że to Ty",
  "This login needs a second factor.": "To logowanie wymaga weryfikacji dwuetapowej.",
  "Code from your authenticator app": "Kod z aplikacji uwierzytelniającej",
  "Use a passkey": "Użyj klucza dostępu",
  "Set up a second factor": "Skonfiguruj weryfikację dwuetapową",
  "You need a second factor to continue. Set one up now.":
    "Aby kontynuować, potrzebujesz weryfikacji dwuetapowej. Skonfiguruj ją teraz.",
  "Your organisation requires a second factor. Until {date} you can log in without one.":
    "Twoja organizacja wymaga weryfikacji dwuetapowej. Do {date} możesz jeszcze logować się bez niej.",
  "Set it up now": "Skonfiguruj teraz",
  "Later": "Później",
  "Create a passkey": "Utwórz klucz dostępu",
  "Use an authenticator app": "Użyj aplikacji uwierzytelniającej",
  "Authenticator app": "Aplikacja uwierzytelniająca",
  "Scan this code with your authenticator app, open the link on this device, or type in the key:":
    "Zeskanuj ten kod w aplikacji uwierzytelniającej, otwórz link na tym urządzeniu albo wpisz klucz:",
  "QR code for the authenticator app": "Kod QR dla aplikacji uwierzytelniającej",
  "Open in authenticator app": "Otwórz w aplikacji uwierzytelniającej",
  "Key": "Klucz",
  "Confirm": "Potwierdź",
  "Code shown by the app": "Kod z aplikacji",
  "Recovery codes": "Kody zapasowe",
  "If you lose your devices, each of these codes lets you log in once. Keep them somewhere safe – they are shown only now.":
    "Jeśli utracisz swoje urządzenia, każdy z tych kodów pozwoli Ci zalogować się raz. Przechowuj je w bezpiecznym miejscu – są wyświetlane tylko teraz.",
  "I have saved them": "Zapisałem je",
  "Passkey on {platform}": "Klucz dostępu na {platform}",
  "this device": "tym urządzeniu",

  // Answering an application
  "This login has expired": "To logowanie wygasło",
  "Go back to the application and start again.": "Wróć do aplikacji i zacznij od nowa.",
  "Log in again to set up a second factor.": "Zaloguj się ponownie, aby skonfigurować weryfikację dwuetapową.",
  "{application} asks you to log in again.": "{application} prosi o ponowne zalogowanie.",
  "Log in to continue to {application}.": "Zaloguj się, aby przejść do {application}.",
  // A device's login (RFC 8628)
  "Use your mail, calendars, contacts and files": "Korzystać z Twojej poczty, kalendarzy, kontaktów i plików",
  "Use your tasks and task lists": "Korzystać z Twoich zadań i list zadań",
  "Log in a device": "Zaloguj urządzenie",

  // Digital credentials
  "Log in with {name}": "Zaloguj się przez {name}",
  "No wallet answered through the browser. Use a wallet on this device or on your phone.":
    "Żaden portfel nie odpowiedział przez przeglądarkę. Użyj portfela na tym urządzeniu lub na telefonie.",
  "Open the wallet on this device": "Otwórz portfel na tym urządzeniu",
  "Or scan this code with the wallet on your phone:": "Lub zeskanuj ten kod portfelem na telefonie:",
  "QR code for the wallet": "Kod QR dla portfela",
  "This page goes on by itself once the wallet answered.":
    "Ta strona przejdzie dalej automatycznie, gdy portfel odpowie.",
  "The wallet's credential was not accepted.": "Poświadczenie z portfela nie zostało zaakceptowane.",
  "The wallet's answer does not belong to a login started in this browser.":
    "Odpowiedź portfela nie należy do logowania rozpoczętego w tej przeglądarce.",
  "This credential is not linked to an account. Log in another way and link it on your account page.":
    "To poświadczenie nie jest powiązane z żadnym kontem. Zaloguj się w inny sposób i powiąż je na stronie konta.",
  "This request has expired": "To żądanie wygasło",
  "Go back to your wallet and start again.": "Wróć do portfela i spróbuj ponownie.",
  "Add to your wallet?": "Dodać do portfela?",
  "A wallet asks for your credential “{title}” from {tenant}.":
    "Portfel prosi o Twoje poświadczenie „{title}” z {tenant}.",
  "A wallet calling itself “{wallet}” asks for your credential “{title}” from {tenant}. Only agree if you started this in your own wallet.":
    "Portfel przedstawiający się jako „{wallet}” prosi o Twoje poświadczenie „{title}” z {tenant}. Wyraź zgodę tylko wtedy, gdy to Ty rozpocząłeś tę operację we własnym portfelu.",
  "Logged in as {address}.": "Zalogowano jako {address}.",
  "Add to wallet": "Dodaj do portfela",
  "Decline": "Odrzuć",
  "Log in to add your credential to your wallet.": "Zaloguj się, aby dodać poświadczenie do portfela.",
  "Enter the code your device shows. Only enter a code from a device you are using yourself.":
    "Wpisz kod widoczny na Twoim urządzeniu. Wpisuj wyłącznie kody z urządzeń, z których sam korzystasz.",
  "This code is not valid. Check it on your device, or start the login there again.":
    "Ten kod jest nieprawidłowy. Sprawdź go na urządzeniu lub rozpocznij logowanie tam jeszcze raz.",
  "Log in to connect your device.": "Zaloguj się, aby połączyć urządzenie.",
  "Your device is logged in": "Urządzenie jest zalogowane",
  "You can go back to your device now.": "Możesz teraz wrócić na swoje urządzenie.",
  "Login declined": "Odrzucono logowanie",
  "Your device was not logged in.": "Urządzenie nie zostało zalogowane.",
  "Continue to {application}": "Przejdź do {application}",
  "You are logged in as {name} ({address}).": "Jesteś zalogowany jako {name} ({address}).",
  "Continue as {name}": "Kontynuuj jako {name}",
  "{application} on this device gets lasting access to {access}.":
    "{application} na tym urządzeniu uzyska stały dostęp do: {access}.",
  "{application} on this device gets access to {access}.":
    "{application} na tym urządzeniu uzyska dostęp do: {access}.",
  "your mail, calendars, contacts and files": "Twojej poczty, kalendarzy, kontaktów i plików",
  "your mail": "Twojej poczty",
  "your tasks": "Twoich zadań",
  "your name and email address": "Twojego imienia, nazwiska i adresu e-mail",
  "This server cannot check whether the program really is {application}.":
    "Ten serwer nie może zweryfikować, czy ten program to rzeczywiście {application}.",
  "Only continue if you started this login yourself.":
    "Kontynuuj tylko wtedy, gdy to Ty rozpocząłeś to logowanie.",
  "Use another account": "Użyj innego konta",
  "Know who you are": "Poznać Twoją tożsamość",
  "See your name": "Zobaczyć Twoją nazwę",
  "See your email address": "Zobaczyć Twój adres e-mail",
  "Stay connected while you are not logged in": "Pozostać połączonym także po Twoim wylogowaniu",
  "Read and send your email (IMAP, SMTP)": "Czytać i wysyłać Twoją pocztę (IMAP, SMTP)",
  "See your roles in this application": "Zobaczyć Twoje role w tej aplikacji",
  "“{name}”": "„{name}”",
  "The application also asks for {names}. This server does not know what that means.":
    "Aplikacja prosi również o {names}. Ten serwer nie wie, co to oznacza.",
  "The application also asks for {names} and {count} more. This server does not know what that means.":
    "Aplikacja prosi również o {names} oraz {count} inne uprawnienia. Ten serwer nie wie, co to oznacza.",
  "This login was not started in this browser, or it has expired. Please start again.":
    "To logowanie nie zostało rozpoczęte w tej przeglądarce lub wygasło. Zacznij od nowa.",
  "The login was cancelled.": "Logowanie zostało anulowane.",
  "The identity provider refused the login.": "Dostawca tożsamości odrzucił logowanie.",
  "The identity provider's answer is incomplete.": "Odpowiedź dostawcy tożsamości jest niekompletna.",
  "The identity provider's answer was not accepted.": "Odpowiedź dostawcy tożsamości nie została zaakceptowana.",
  "The identity provider could not be reached or answered unexpectedly.":
    "Dostawca tożsamości był nieosiągalny lub odpowiedział w nieoczekiwany sposób.",
  "The identity provider's answer does not name its issuer (iss, RFC 9207), although the provider announces that it does. An administrator can correct this at the provider – in Keycloak by switching off “Exclude Issuer From Authentication Response” for this client.":
    "Odpowiedź dostawcy tożsamości nie zawiera wydawcy (iss, RFC 9207), mimo że dostawca deklaruje jego wysyłanie. Administrator może to poprawić po stronie dostawcy – w Keycloak poprzez wyłączenie opcji „Exclude Issuer From Authentication Response” dla tego klienta.",
  "The identity provider is switched off.": "Dostawca tożsamości jest wyłączony.",
  "This login is linked to another account already.": "To logowanie jest już powiązane z innym kontem.",
  "There is no kernoid account for this login. Ask your administrator.":
    "Dla tego logowania nie ma tutaj konta. Skontaktuj się z administratorem.",
  "Log in to the account with this address to link it.": "Zaloguj się na konto z tym adresem, aby je połączyć.",
  "This login was started to link it to an account.": "To logowanie zostało rozpoczęte w celu połączenia z kontem.",
  "Allow {application}?": "Zezwolić aplikacji {application}?",
  "{application} asks to:": "{application} prosi o możliwość:",
  "You can withdraw this on your account page at any time.":
    "Możesz to cofnąć w dowolnym momencie na stronie swojego konta.",
  "Allow": "Zezwól",
  "Not allowed": "Brak dostępu",
  "This account may not use {application}.": "To konto nie ma uprawnień do korzystania z {application}.",
  "Back to the application": "Powrót do aplikacji",

  // The account page
  "Name": "Nazwa",
  "Save": "Zapisz",
  "Display name": "Nazwa wyświetlana",
  "Saved.": "Zapisano.",
  "Change password": "Zmień hasło",
  "Current password": "Obecne hasło",
  "New password": "Nowe hasło",
  "Password changed – your other sessions have ended.": "Hasło zostało zmienione – Twoje pozostałe sesje zostały zakończone.",
  "Remove the authenticator app": "Usuń aplikację uwierzytelniającą",
  "The authenticator app was removed.": "Aplikacja uwierzytelniająca została usunięta.",
  "Set up an authenticator app": "Skonfiguruj aplikację uwierzytelniającą",
  "The authenticator app is set up.": "Aplikacja uwierzytelniająca została skonfigurowana.",
  "Passkeys": "Klucze dostępu",
  "Remove": "Usuń",
  "The passkey was removed.": "Klucz dostępu został usunięty.",
  " – last used {date}": " – ostatnio użyty {date}",
  "never": "nigdy",
  "No passkeys yet.": "Brak kluczy dostępu.",
  "The passkey was created.": "Klucz dostępu został utworzony.",
  "{count} left.": "Pozostało: {count}.",
  "Make new recovery codes": "Wygeneruj nowe kody zapasowe",
  "Applications": "Aplikacje",
  "You have not allowed any application anything yet.": "Nie udzielono jeszcze dostępu żadnej aplikacji.",
  " – since {date}": " – od {date}",
  " – also while you are not logged in, since {date}": " – także bez zalogowania, od {date}",
  "Withdraw": "Cofnij",
  "{application} no longer has access.": "{application} nie ma już dostępu.",
  "Sessions": "Sesje",
  "This browser": "Ta przeglądarka",
  "Unknown device": "Nieznane urządzenie",
  "End": "Zakończ",
  "The session has ended.": "Sesja została zakończona.",
  "Log out": "Wyloguj się",
  "You are logged out.": "Wylogowano.",
};

function pick(): Lang {
  const asked = new URLSearchParams(window.location.search).get("lang");
  if (asked === "de" || asked === "pl" || asked === "en") return asked;
  for (const language of navigator.languages ?? [navigator.language]) {
    const primary = language.toLowerCase().split("-")[0];
    if (primary === "de" || primary === "pl" || primary === "en") return primary;
  }
  return "en";
}

export const lang: Lang = pick();

const translations: Partial<Record<Lang, Record<Key, string>>> = { de, pl };

/** The text in the page's language, with `{name}` filled in from `values`. */
export function t(key: Key, values: Record<string, string | number> = {}): string {
  const text: string = translations[lang]?.[key] ?? key;
  const all = { product, ...values };
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in all ? String(all[name as keyof typeof all]) : whole));
}

/** A date (and time) as people of the page's language write it. */
export function when(value: string | Date, withTime = true): string {
  const date = typeof value === "string" ? new Date(value) : value;
  return withTime ? date.toLocaleString(lang) : date.toLocaleDateString(lang);
}
