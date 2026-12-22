// SPDX-License-Identifier: MIT
package dev.kernoid.sdk;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/**
 * Lies, invisible, between the app and the browser's tab with the login. It comes to the front in one of two ways: with
 * the callback, from {@link CallbackActivity} – or without, when the person closed the tab.
 */
public final class LoginActivity extends Activity {
    static final String URL = "url";
    private static final String STARTED = "started";

    /** Hears how the login window ended. All of this happens on the main thread. */
    interface Listener {
        /** The callback, or null if the person closed the window. */
        void onEnd(String callback);

        void onError(String message);
    }

    private static Listener listener;
    private static LoginActivity shown;

    private boolean started;

    /** Whoever waited before hears that nothing came. */
    static void await(Listener next) {
        cancel();
        listener = next;
    }

    static boolean isWaiting() {
        return listener != null;
    }

    static void cancel() {
        end(null);
        if (shown != null) shown.finish();
    }

    private static void end(String callback) {
        Listener waiting = listener;
        listener = null;
        if (waiting != null) waiting.onEnd(callback);
    }

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        shown = this;
        started = saved != null && saved.getBoolean(STARTED);
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putBoolean(STARTED, started);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        Uri callback = intent.getData();
        end(callback == null ? null : callback.toString());
        finish();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (isFinishing()) return;
        // Android ended the app while the browser was in front: nobody waits any more.
        if (started || listener == null) {
            end(null);
            finish();
            return;
        }
        started = true;
        Intent browser = new Intent(Intent.ACTION_VIEW, Uri.parse(getIntent().getStringExtra(URL)));
        browser.addCategory(Intent.CATEGORY_BROWSABLE);
        // Asks a browser that can for a tab over the app (Custom Tabs); others open as they are.
        Bundle extras = new Bundle();
        extras.putBinder("android.support.customtabs.extra.SESSION", null);
        browser.putExtras(extras);
        try {
            startActivity(browser);
        } catch (ActivityNotFoundException error) {
            Listener waiting = listener;
            listener = null;
            if (waiting != null) waiting.onError("there is no browser");
            finish();
        }
    }

    @Override
    protected void onDestroy() {
        if (shown == this) shown = null;
        super.onDestroy();
    }
}
