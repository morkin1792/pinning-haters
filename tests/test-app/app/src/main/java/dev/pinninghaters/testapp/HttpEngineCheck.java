// SPDX-License-Identifier: GPL-3.0-or-later
package dev.pinninghaters.testapp;

import android.content.Context;
import android.net.http.HttpEngine;
import android.net.http.HttpException;
import android.net.http.UrlRequest;
import android.net.http.UrlResponseInfo;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * CronetCheck's request through HttpEngine, the Cronet that is part of Android: pins that match
 * nothing, and no exemption for chains from a non-built-in root. Untargeted, the request dies on the
 * pins with or without a proxy. It passes when the native pin call was neutralised, and through a
 * proxy also when the proxy's CA is in the engine's trust store (`http_engine`, both). A phone whose
 * Android has no HttpEngine skips it.
 */
final class HttpEngineCheck {
    private HttpEngineCheck() {}

    static String run(Context context) {
        try {
            Class.forName("android.net.http.HttpEngine");
        } catch (ClassNotFoundException e) {
            return "http_engine_pins SKIP: this Android has no HttpEngine";
        }
        final String host = BuildConfig.TEST_HOST_PLAIN;
        final ExecutorService executor = Executors.newSingleThreadExecutor();
        HttpEngine engine = null;
        try {
            final Set<byte[]> pins = new HashSet<>();
            pins.add(new byte[32]);
            final byte[] backup = new byte[32];
            Arrays.fill(backup, (byte) 1);
            pins.add(backup);
            engine = new HttpEngine.Builder(context)
                    .setEnablePublicKeyPinningBypassForLocalTrustAnchors(false)
                    .addPublicKeyPins(host, pins, false, Instant.now().plusSeconds(24 * 3600))
                    .build();
            final CountDownLatch done = new CountDownLatch(1);
            final String[] verdict = {"http_engine_pins FAIL: no verdict after 25s"};
            engine.newUrlRequestBuilder("https://" + host + "/", executor, new UrlRequest.Callback() {
                @Override
                public void onRedirectReceived(UrlRequest request, UrlResponseInfo info, String newLocationUrl) {
                    request.followRedirect();
                }

                @Override
                public void onResponseStarted(UrlRequest request, UrlResponseInfo info) {
                    verdict[0] = "http_engine_pins PASS: HTTP " + info.getHttpStatusCode()
                            + " despite non-matching HttpEngine pins with the local-anchor bypass off";
                    request.cancel();
                }

                @Override
                public void onReadCompleted(UrlRequest request, UrlResponseInfo info, ByteBuffer byteBuffer) {}

                @Override
                public void onSucceeded(UrlRequest request, UrlResponseInfo info) {
                    done.countDown();
                }

                @Override
                public void onFailed(UrlRequest request, UrlResponseInfo info, HttpException error) {
                    verdict[0] = "http_engine_pins FAIL: " + error.getMessage();
                    done.countDown();
                }

                @Override
                public void onCanceled(UrlRequest request, UrlResponseInfo info) {
                    done.countDown();
                }
            }).build().start();
            done.await(25, TimeUnit.SECONDS);
            return verdict[0];
        } catch (Throwable e) {
            return "http_engine_pins FAIL: " + e;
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
