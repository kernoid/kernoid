// SPDX-License-Identifier: MIT
package dev.kernoid.sdk;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/**
 * Where the browser comes back: hands the callback to the {@link LoginActivity} that waits under the browser's tab,
 * which clears the tab away.
 */
public final class CallbackActivity extends Activity {
    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        if (LoginActivity.isWaiting()) {
            Intent back = new Intent(this, LoginActivity.class);
            back.setData(getIntent().getData());
            back.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            startActivity(back);
        }
        finish();
    }
}
