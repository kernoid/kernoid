// SPDX-License-Identifier: MIT
package dev.kernoid.sdk;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import androidx.annotation.NonNull;

import io.flutter.embedding.engine.plugins.FlutterPlugin;
import io.flutter.embedding.engine.plugins.activity.ActivityAware;
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** What the login needs of Android: the browser's tab over the app, and the Keystore. */
public final class KernoidSdkPlugin implements FlutterPlugin, ActivityAware, MethodChannel.MethodCallHandler {
    private MethodChannel channel;
    private Context context;
    private Activity activity;
    private KeyStorage storage;
    // Off the main thread, one at a time: a write is never overtaken by a read.
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler main = new Handler(Looper.getMainLooper());

    @Override
    public void onAttachedToEngine(@NonNull FlutterPluginBinding binding) {
        context = binding.getApplicationContext();
        storage = new KeyStorage(context);
        channel = new MethodChannel(binding.getBinaryMessenger(), "dev.kernoid.sdk");
        channel.setMethodCallHandler(this);
    }

    @Override
    public void onDetachedFromEngine(@NonNull FlutterPluginBinding binding) {
        channel.setMethodCallHandler(null);
        channel = null;
    }

    @Override
    public void onAttachedToActivity(@NonNull ActivityPluginBinding binding) {
        activity = binding.getActivity();
    }

    @Override
    public void onReattachedToActivityForConfigChanges(@NonNull ActivityPluginBinding binding) {
        activity = binding.getActivity();
    }

    @Override
    public void onDetachedFromActivityForConfigChanges() {
        activity = null;
    }

    @Override
    public void onDetachedFromActivity() {
        activity = null;
    }

    @Override
    public void onMethodCall(@NonNull MethodCall call, @NonNull MethodChannel.Result result) {
        switch (call.method) {
            case "authenticate":
                authenticate(call.argument("url"), call.argument("scheme"), result);
                break;
            case "cancel":
                LoginActivity.cancel();
                result.success(null);
                break;
            case "open":
                open(call.argument("url"), result);
                break;
            case "read":
            case "write":
            case "delete":
                keep(call.method, call.argument("key"), call.argument("value"), result);
                break;
            default:
                result.notImplemented();
        }
    }

    private void authenticate(String url, String scheme, MethodChannel.Result result) {
        if (url == null || scheme == null) {
            result.error("login", "no URL or scheme given", null);
            return;
        }
        if (activity == null) {
            result.error("login", "the app shows no window", null);
            return;
        }
        // Said now, not after a login that finds no way back.
        Intent back = new Intent(Intent.ACTION_VIEW, Uri.parse(scheme + ":/login")).setPackage(context.getPackageName());
        if (context.getPackageManager().resolveActivity(back, 0) == null) {
            result.error(
                    "login",
                    "no login comes back to " + scheme + ": – use the application id, " + context.getPackageName()
                            + ", or declare the scheme (https://kernoid.dev/flutter/#android)",
                    null);
            return;
        }
        LoginActivity.await(new LoginActivity.Listener() {
            @Override
            public void onEnd(String callback) {
                result.success(callback);
            }

            @Override
            public void onError(String message) {
                result.error("login", message, null);
            }
        });
        activity.startActivity(new Intent(activity, LoginActivity.class).putExtra(LoginActivity.URL, url));
    }

    private void open(String url, MethodChannel.Result result) {
        if (url == null) {
            result.error("open", "no URL given", null);
            return;
        }
        Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            context.startActivity(browser);
            result.success(null);
        } catch (ActivityNotFoundException error) {
            result.error("open", "there is no browser", null);
        }
    }

    private void keep(String method, String key, String value, MethodChannel.Result result) {
        if (key == null || (value == null && method.equals("write"))) {
            result.error("key_store", "no key or value given", null);
            return;
        }
        worker.execute(() -> {
            try {
                String answer = null;
                if (method.equals("read")) answer = storage.read(key);
                else if (method.equals("write")) storage.write(key, value);
                else storage.delete(key);
                final String done = answer;
                main.post(() -> result.success(done));
            } catch (Exception error) {
                main.post(() -> result.error("key_store", "the Keystore: " + error.getMessage(), null));
            }
        });
    }
}
