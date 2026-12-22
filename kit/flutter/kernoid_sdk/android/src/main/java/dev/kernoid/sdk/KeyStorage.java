// SPDX-License-Identifier: MIT
package dev.kernoid.sdk;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The login, encrypted with AES-GCM under a key of the Android Keystore that never leaves it, in a SharedPreferences
 * file of its own; the name it is kept under is the associated data, so a value cannot be moved to another. A copy
 * restored on another device cannot be decrypted there and reads as nothing. (As in kernoid's own apps:
 * kernoid_native's KeyStorePlugin.)
 */
final class KeyStorage {
    private static final String PREFERENCES = "kernoid_sdk.key_store";
    private static final String ALIAS = "kernoid_sdk.key_store";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final Context context;

    KeyStorage(Context context) {
        this.context = context;
    }

    String read(String key) throws GeneralSecurityException {
        String stored = preferences().getString(key, null);
        if (stored == null) return null;
        try {
            byte[] bytes = Base64.decode(stored, Base64.NO_WRAP);
            if (bytes.length < IV_BYTES) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey(), new GCMParameterSpec(TAG_BITS, bytes, 0, IV_BYTES));
            cipher.updateAAD(key.getBytes(StandardCharsets.UTF_8));
            return new String(cipher.doFinal(bytes, IV_BYTES, bytes.length - IV_BYTES), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException unreadable) {
            // Restored from another device, or broken: nothing kept.
            return null;
        }
    }

    void write(String key, String value) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, secretKey());
        cipher.updateAAD(key.getBytes(StandardCharsets.UTF_8));
        byte[] iv = cipher.getIV();
        byte[] sealed = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
        byte[] stored = new byte[iv.length + sealed.length];
        System.arraycopy(iv, 0, stored, 0, iv.length);
        System.arraycopy(sealed, 0, stored, iv.length, sealed.length);
        // Written at once: a renewed login replaces one that is used up.
        if (!preferences().edit().putString(key, Base64.encodeToString(stored, Base64.NO_WRAP)).commit()) {
            throw new IllegalStateException("the key store could not be written");
        }
    }

    void delete(String key) {
        if (!preferences().edit().remove(key).commit()) {
            throw new IllegalStateException("what was kept could not be removed");
        }
    }

    private SharedPreferences preferences() {
        return context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE);
    }

    private static SecretKey secretKey() throws GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        try {
            store.load(null);
        } catch (java.io.IOException error) {
            throw new GeneralSecurityException(error);
        }
        java.security.Key existing = store.getKey(ALIAS, null);
        if (existing instanceof SecretKey) return (SecretKey) existing;
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                        ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build();
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(spec);
        return generator.generateKey();
    }
}
