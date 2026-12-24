// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

import android.app.Activity;
import android.net.http.SslError;
import android.os.Handler;
import android.os.Looper;
import android.webkit.SslErrorHandler;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.net.URL;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.function.Consumer;
import javax.net.ssl.HttpsURLConnection;

/**
 * webview: a chain platform trust rejects. Chromium verifies in its own Java code
 * (AndroidNetworkLibrary.verifyServerCertificates in the provider's DEX), not through conscrypt's
 * callback, so this exercises the `chromium` surface and nothing else. No proxy involved.
 *
 * webview_certificate: app code that reads WebView.getCertificate() and wants the real server's. The
 * leaf must be signed by a key of TEST_PINS; WebView gives no more than the leaf, so the certificate
 * holding that key is taken from an ordinary connection to the same host.
 */
final class WebViewCheck {
    private WebViewCheck() {}

    private static final String URL = "https://" + Checks.UNTRUSTED_HOST + "/";

    static void run(Activity activity, Consumer<String> done) {
        load(activity, URL, "webview", done, wv -> done.accept("webview PASS: loaded " + URL + " (Chromium verifier overridden)"));
    }

    static void runCertificate(Activity activity, Consumer<String> done) {
        final String url = "https://" + BuildConfig.TEST_HOST_PLAIN + "/";
        load(activity, url, "webview_certificate", done, wv -> {
            final X509Certificate leaf = wv.getCertificate() == null ? null : wv.getCertificate().getX509Certificate();
            new Thread(() -> {
                final String line = "webview_certificate " + certificateVerdict(leaf, url);
                activity.runOnUiThread(() -> done.accept(line));
            }).start();
        });
    }

    private static String certificateVerdict(X509Certificate leaf, String url) {
        if (leaf == null) return "FAIL: WebView has no certificate for the page";
        try {
            HttpsURLConnection c = (HttpsURLConnection) new URL(url).openConnection();
            c.connect();
            Certificate[] chain = c.getServerCertificates();
            c.disconnect();
            for (Certificate cert : chain) {
                String pin = android.util.Base64.encodeToString(
                        MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded()), android.util.Base64.NO_WRAP);
                if (!java.util.Arrays.asList(BuildConfig.TEST_PINS.split(",")).contains(pin)) continue;
                try {
                    leaf.verify(cert.getPublicKey());
                    return "PASS: " + leaf.getSubjectX500Principal().getName() + " is signed by a pinned key";
                } catch (java.security.GeneralSecurityException notThisOne) {
                    // a pinned certificate further up the chain
                }
            }
            return "FAIL: no pinned key signed it (issuer " + leaf.getIssuerX500Principal().getName() + ")";
        } catch (Exception e) {
            return "FAIL: " + e;
        }
    }

    /** Loads `page` in a new WebView: `loaded` once when it settles, or a FAIL line for `check` to `done`. */
    private static void load(Activity activity, String page, String check, Consumer<String> done, Consumer<WebView> loaded) {
        final boolean[] reported = {false};
        final WebView wv = new WebView(activity);
        // A cached page comes with the certificate of the run that stored it.
        wv.getSettings().setCacheMode(WebSettings.LOAD_NO_CACHE);
        final Handler handler = new Handler(Looper.getMainLooper());
        // The WebView is in no view tree: this pending callback is what keeps the garbage collector from
        // taking it in the middle of the load. (R8 removes a static field that is only written.)
        final Runnable timeout = () -> {
            wv.stopLoading();
            report(reported, done, check + " FAIL: no verdict after 25s");
        };
        wv.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedSslError(WebView view, SslErrorHandler h, SslError error) {
                h.cancel();
                handler.removeCallbacks(timeout);
                report(reported, done, check + " FAIL: SSL error " + error.getPrimaryError() + " (platform trust rejected the chain)");
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (!request.isForMainFrame()) return;
                handler.removeCallbacks(timeout);
                report(reported, done, check + " FAIL: " + error.getDescription());
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                handler.removeCallbacks(timeout);
                if (reported[0]) return;
                reported[0] = true;
                loaded.accept(view);
            }
        });
        handler.postDelayed(timeout, 25000);
        wv.loadUrl(page);
    }

    private static void report(boolean[] reported, Consumer<String> done, String line) {
        if (reported[0]) return;
        reported[0] = true;
        done.accept(line);
    }
}
