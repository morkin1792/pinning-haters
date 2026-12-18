package org.chromium.net;

import java.util.Date;
import java.util.Set;

// The boundary between Cronet's API and implementation jars: these names survive minification.
public abstract class ICronetEngineBuilder {
    public abstract ICronetEngineBuilder addPublicKeyPins(String hostName, Set<byte[]> pinsSha256,
                                                          boolean includeSubdomains, Date expirationDate);
    public abstract ICronetEngineBuilder enablePublicKeyPinningBypassForLocalTrustAnchors(boolean value);
}
