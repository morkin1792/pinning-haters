package org.chromium.net.impl;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;
import org.chromium.net.ICronetEngineBuilder;

/** Shape of Cronet's builder: covariant returns (javac adds the ICronetEngineBuilder bridges). */
public class CronetEngineBuilderImpl extends ICronetEngineBuilder {
    private final List<Object> mPkps = new ArrayList<>();
    private boolean mPublicKeyPinningBypassForLocalTrustAnchorsEnabled = true;

    @Override
    public CronetEngineBuilderImpl addPublicKeyPins(String hostName, Set<byte[]> pinsSha256,
                                                    boolean includeSubdomains, Date expirationDate) {
        if (hostName == null) throw new NullPointerException("The hostname cannot be null");
        try {
            for (byte[] pin : pinsSha256) {
                if (pin == null || pin.length != 32) throw new IllegalArgumentException("Public key pin is invalid");
                mPkps.add(pin);
            }
        } catch (RuntimeException e) {
            throw new IllegalArgumentException(e);
        }
        return this;
    }

    @Override
    public CronetEngineBuilderImpl enablePublicKeyPinningBypassForLocalTrustAnchors(boolean value) {
        mPublicKeyPinningBypassForLocalTrustAnchorsEnabled = value;
        return this;
    }
}
