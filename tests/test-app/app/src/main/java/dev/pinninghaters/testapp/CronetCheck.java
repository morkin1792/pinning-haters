// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

import android.content.Context;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.chromium.net.CronetEngine;
import org.chromium.net.CronetException;
import org.chromium.net.UrlRequest;
import org.chromium.net.UrlResponseInfo;

/**
 * Embedded Cronet with its own public-key pins, set the strict way: pins that match nothing, and the
 * exemption for chains from a non-built-in root turned off, so native code enforces them on every
 * connection. Untargeted, the request dies with ERR_SSL_PINNED_KEY_NOT_IN_CERT_CHAIN with or without
 * a proxy. It passes only when the builder calls were neutralised (`cronet_pins`); through a proxy
 * it also needs the Chromium verifier patch (`chromium`).
 */
final class CronetCheck {
    private CronetCheck() {}

    static String run(Context context) {
        final String host = BuildConfig.TEST_HOST_PLAIN;
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        CronetEngine engine = null;
        try {
            final Set<byte[]> pins = new HashSet<>();
            pins.add(new byte[32]);
            final byte[] backup = new byte[32];
            Arrays.fill(backup, (byte) 1);
            pins.add(backup);
            engine = new CronetEngine.Builder(context)
                    .enablePublicKeyPinningBypassForLocalTrustAnchors(false)
                    .addPublicKeyPins(host, pins, false, new Date(System.currentTimeMillis() + 24L * 3600 * 1000))
                    .build();
            final CountDownLatch done = new CountDownLatch(1);
            final String[] verdict = {"cronet_pins FAIL: no verdict after 25s"};
            engine.newUrlRequestBuilder("https://" + host + "/", new UrlRequest.Callback() {
                @Override
                public void onRedirectReceived(UrlRequest request, UrlResponseInfo info, String newLocationUrl) {
                    request.followRedirect();
                }

                @Override
                public void onResponseStarted(UrlRequest request, UrlResponseInfo info) {
                    verdict[0] = "cronet_pins PASS: HTTP " + info.getHttpStatusCode()
                            + " despite non-matching Cronet pins with the local-anchor bypass off";
                    request.cancel();
                }

                @Override
                public void onReadCompleted(UrlRequest request, UrlResponseInfo info, ByteBuffer byteBuffer) {}

                @Override
                public void onSucceeded(UrlRequest request, UrlResponseInfo info) {
                    done.countDown();
                }

                @Override
                public void onFailed(UrlRequest request, UrlResponseInfo info, CronetException error) {
                    verdict[0] = "cronet_pins FAIL: " + error.getMessage();
                    done.countDown();
                }

                @Override
                public void onCanceled(UrlRequest request, UrlResponseInfo info) {
                    done.countDown();
                }
            }, executor).build().start();
            done.await(25, TimeUnit.SECONDS);
            return verdict[0];
        } catch (Throwable e) {
            return "cronet_pins FAIL: " + e;
        } finally {
            if (engine != null) {
                try {
                    engine.shutdown();
                } catch (Throwable ignored) {
                    // a request still winding down: the engine goes with the process anyway
                }
            }
            executor.shutdown();
        }
    }
}
