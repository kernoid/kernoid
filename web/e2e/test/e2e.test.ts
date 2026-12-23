// SPDX-License-Identifier: AGPL-3.0-or-later
// The WebAssembly build as the web app uses it: a keyring that makes a key, protects and unlocks it, and encrypts
// mail as PGP/MIME – the same code as kit/crypt's own tests of `openpgp`, here through its JavaScript bindings.
import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { initSync, isEncrypted, Keyring, normalizeRecoveryCode, recoveryCode } from '../dist/kernoid_e2e.js';

beforeAll(() => {
  initSync({ module: readFileSync(new URL('../dist/kernoid_e2e_bg.wasm', import.meta.url)) });
});

const mail = new TextEncoder().encode(
  'From: ada@example.org\r\nTo: bob@example.org\r\nSubject: The plan\r\n\r\nMeet at noon.\r\n',
);

describe('@kernoid/e2e', () => {
  it('makes, protects and unlocks a post-quantum key', () => {
    const ring = new Keyring();
    const fingerprint = ring.generate('pqc', ['ada@example.org']);
    expect(ring.kind(fingerprint)).toBe('pqc');
    expect(ring.addresses(fingerprint)).toEqual(['ada@example.org']);
    const code = recoveryCode();
    const copy = ring.protect(fingerprint, code);
    const other = new Keyring();
    expect(() => other.unlock(copy, 'wrong')).toThrow();
    expect(other.unlock(copy, normalizeRecoveryCode(code.toLowerCase()))).toBe(fingerprint);
  });

  it('encrypts mail for a recipient and verifies the sender', () => {
    const ada = new Keyring();
    const bob = new Keyring();
    const adaKey = ada.generate('pqc', ['ada@example.org']);
    const bobKey = bob.generate('compatible', ['bob@example.org']);
    ada.addPublic(bob.publicKey(bobKey));
    bob.addPublic(ada.publicKey(adaKey));

    const encrypted = ada.encryptMessage(mail, [bobKey], adaKey);
    expect(isEncrypted(encrypted)).toBe(true);
    expect(new TextDecoder().decode(encrypted)).toContain('Subject: [...]');

    const opened = bob.decryptMessage(encrypted, [adaKey]);
    expect(new TextDecoder().decode(opened.data)).toContain('Subject: The plan');
    expect(opened.signed).toBe(true);
    expect(opened.verifiedBy).toBe(adaKey);

    const summary = JSON.parse(bob.decryptSummary(ada.encryptedSummary(mail, [bobKey])));
    expect(summary).toEqual({ subject: 'The plan', preview: 'Meet at noon.', hasAttachment: false });
  });

  it('names the sender it was delivered from, and only warns of another one inside', () => {
    const eve = new Keyring();
    const bob = new Keyring();
    const eveKey = eve.generate('compatible', ['eve@example.net']);
    const bobKey = bob.generate('compatible', ['bob@example.org']);
    eve.addPublic(bob.publicKey(bobKey));
    bob.addPublic(eve.publicKey(eveKey));
    const [outside, inside] = [{ name: null, email: 'eve@example.net' }, { name: 'Ada', email: 'ada@example.org' }];
    const open = (from: string) => {
      const text = `From: ${from}\r\nTo: bob@example.org\r\nSubject: Hello\r\n\r\nPay this.\r\n`;
      return bob.decryptMessage(eve.encryptMessage(new TextEncoder().encode(text), [bobKey], eveKey), [eveKey]);
    };

    // Signed by Eve, delivered from Eve, and says it is Ada's.
    expect(JSON.parse(open('Ada <ada@example.org>').sender(JSON.stringify([outside])))).toEqual({ from: [outside], verified: true, claimed: [inside] });
    // The same address, whatever its case: with the name inside.
    const same = { name: 'Eve', email: 'EVE@example.net' };
    expect(JSON.parse(open('Eve <EVE@example.net>').sender(JSON.stringify([outside])))).toEqual({ from: [same], verified: true, claimed: null });
    // Delivered from nobody: signed by nobody one can name.
    expect(JSON.parse(open('Ada <ada@example.org>').sender('[]'))).toEqual({ from: [], verified: false, claimed: [inside] });
    expect(() => open('ada@example.org').sender('nothing')).toThrow();
  });

  it('recovers a key through the tenant', () => {
    // The administrator's recovery key, its secret kept as a file.
    const admin = new Keyring();
    const recovery = admin.generate('pqc', ['recovery@firma.example']);
    const recoveryFile = new TextEncoder().encode(admin.exportSecret(recovery));

    // The account's app makes its key and the copy for the recovery key.
    const account = new Keyring();
    const key = account.generate('pqc', ['ada@firma.example']);
    account.addPublic(admin.publicKey(recovery));
    const copy = account.encrypt(new TextEncoder().encode(account.exportSecret(key)), [recovery], undefined, false);

    // Later, elsewhere: the administrator decrypts the copy with the recovery file …
    const restorer = new Keyring();
    restorer.importSecret(recoveryFile);
    const recovered = restorer.decrypt(copy, []).data;

    // … and the account sets the key in again.
    const again = new Keyring();
    expect(again.importSecret(recovered)).toBe(key);
    const sealed = account.encryptMessage(mail, [key], undefined);
    expect(new TextDecoder().decode(again.decryptMessage(sealed, []).data)).toContain('The plan');
  });
});
