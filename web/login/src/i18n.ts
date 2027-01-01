// SPDX-License-Identifier: AGPL-3.0-or-later
// The texts of the login UI in English and German. The English text is the key; the language is the browser's first
// one kernoid knows (`?lang=de` or `?lang=en` overrides it). Placeholders are written `{name}`;
// `{product}` is kernoid, or the program it is built into.

import { product } from "../../brand.js";

export type Lang = "en" | "de";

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
  "Your organisation does not allow this way to log in. Take another one.": "Ihre Organisation erlaubt diesen Anmeldeweg nicht. Nehmen Sie einen anderen.",
  "This password is easy to guess: it is a name or an address, repeats itself or is a plain sequence.":
    "Dieses Passwort ist leicht zu erraten: Es ist ein Name oder eine Adresse, wiederholt sich oder ist eine einfache Folge.",
  "This password is in a list of leaked passwords. Take another one.": "Dieses Passwort steht in einer Liste bekannt gewordener Passwörter. Nehmen Sie ein anderes.",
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

function pick(): Lang {
  const asked = new URLSearchParams(window.location.search).get("lang");
  if (asked === "de" || asked === "en") return asked;
  for (const language of navigator.languages ?? [navigator.language]) {
    const primary = language.toLowerCase().split("-")[0];
    if (primary === "de" || primary === "en") return primary;
  }
  return "en";
}

export const lang: Lang = pick();

/** The text in the page's language, with `{name}` filled in from `values`. */
export function t(key: Key, values: Record<string, string | number> = {}): string {
  const text: string = lang === "de" ? de[key] : key;
  const all = { product, ...values };
  return text.replace(/\{(\w+)\}/g, (whole, name: string) => (name in all ? String(all[name as keyof typeof all]) : whole));
}

/** A date (and time) as people of the page's language write it. */
export function when(value: string | Date, withTime = true): string {
  const date = typeof value === "string" ? new Date(value) : value;
  return withTime ? date.toLocaleString(lang) : date.toLocaleDateString(lang);
}
