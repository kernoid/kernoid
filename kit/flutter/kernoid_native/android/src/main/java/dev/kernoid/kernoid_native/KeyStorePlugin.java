// SPDX-License-Identifier: MIT
package dev.kernoid.kernoid_native;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Handler;
import android.os.Looper;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import androidx.annotation.NonNull;

import io.flutter.embedding.engine.plugins.FlutterPlugin;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The system's key store for kernoid_shell's {@code KeyStore} on Android – kernoid's own, no plugin: values are kept
 * encrypted with AES-GCM under a key of the Android Keystore that never leaves it, in a SharedPreferences file of
 * their own; the key's name is the associated data, so a value cannot be moved to another key. A copy restored on
 * another device cannot be decrypted there and reads as nothing. The other systems reach their key stores through the
 * Rust side ({@code kernoid_client::keystore}).
 */
public final class KeyStorePlugin implements FlutterPlugin, MethodChannel.MethodCallHandler {
    private static final String CHANNEL = "dev.kernoid.kernoid_native/key_store";
    private static final String PREFERENCES = "kernoid_native.key_store";
    private static final String ALIAS = "kernoid_native.key_store";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private MethodChannel channel;
    private Context context;
    // Off the main thread, one at a time: a write is never overtaken by a read.
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    @Override
    public void onAttachedToEngine(@NonNull FlutterPluginBinding binding) {
        context = binding.getApplicationContext();
        channel = new MethodChannel(binding.getBinaryMessenger(), CHANNEL);
        channel.setMethodCallHandler(this);
    }

    @Override
    public void onDetachedFromEngine(@NonNull FlutterPluginBinding binding) {
        channel.setMethodCallHandler(null);
        channel = null;
    }

    @Override
    public void onMethodCall(@NonNull MethodCall call, @NonNull MethodChannel.Result result) {
        final String key = call.argument("key");
        if (key == null) {
            result.error("key_store", "no key given", null);
            return;
        }
        final String method = call.method;
        final String value = call.argument("value");
        worker.execute(() -> {
            try {
                Object answer = null;
                switch (method) {
                    case "read":
                        answer = read(key);
                        break;
                    case "write":
                        if (value == null) throw new IllegalArgumentException("no value given");
                        write(key, value);
                        break;
                    case "delete":
                        preferences().edit().remove(key).commit();
                        break;
                    default:
                        main.post(result::notImplemented);
                        return;
                }
                final Object done = answer;
                main.post(() -> result.success(done));
            } catch (Exception error) {
                main.post(() -> result.error("key_store", error.getMessage(), null));
            }
        });
    }

    private String read(String key) throws GeneralSecurityException {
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

    private void write(String key, String value) throws GeneralSecurityException {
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
