// SPDX-License-Identifier: GPL-3.0-or-later
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Main LIBRARY CLASS|none: runs add_roots against the stand-in on the class path, under -Xcheck:jni. */
public class Main {
    static native String addRoots(byte[] cas);
    static native void registerPins(Class<?> natives, boolean current);
    static native boolean replacePins(boolean current);
    static native int pins();

    static void addPin(Class<?> natives, boolean current) throws Exception {
        if (current)
            natives.getMethod("Muq3ic6p", long.class, Object.class, Object.class, boolean.class, long.class)
                    .invoke(null, 1L, "host", new byte[0][], true, 2L);
        else
            natives.getMethod("MB198bG8", long.class, String.class, byte[][].class, boolean.class, long.class)
                    .invoke(null, 1L, "host", new byte[0][], true, 2L);
    }

    static void append(ByteArrayOutputStream out, byte[] der) throws Exception {
        out.write(ByteBuffer.allocate(4).order(ByteOrder.nativeOrder()).putInt(der.length).array());
        out.write(der);
    }

    static void expect(String what, Object want, Object got) {
        if (!want.equals(got)) throw new AssertionError(what + ": expected " + want + ", got " + got);
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        expect("no CA", "no_proxy_ca X509Util", addRoots(new byte[0]));
        // Any real certificates will do, so the JDK's own roots. More than one JNI frame's worth.
        KeyStore roots = KeyStore.getInstance(new File(System.getProperty("java.home"), "lib/security/cacerts"),
                                              "changeit".toCharArray());
        List<Certificate> sent = new ArrayList<>();
        ByteArrayOutputStream cas = new ByteArrayOutputStream();
        for (String alias : Collections.list(roots.aliases())) {
            if (sent.size() == 40) break;
            sent.add(roots.getCertificate(alias));
            append(cas, roots.getCertificate(alias).getEncoded());
            if (sent.size() == 1) append(cas, new byte[] {0x30, 1, 2});  // not a certificate: skipped
        }
        if (args[1].equals("none")) {
            expect("no class", "contract_missing X509Util", addRoots(cas.toByteArray()));
            expect("no class to register on", false, replacePins(true));
            return;
        }
        expect("garbage only", "contract_missing setCertificateEntry", addRoots(new byte[] {2, 0, 0, 0, 1, 2}));
        cas.write(new byte[] {1, 1, 0, 0, 7});  // longer than what follows: ignored
        expect("result", "ok", addRoots(cas.toByteArray()));

        Class<?> util = Class.forName(args[1]);
        expect("trust manager rebuilt from", sent.size(), util.getField("sLoaded").getInt(null));
        java.lang.reflect.Field field = util.getDeclaredField("sTestKeyStore");
        field.setAccessible(true);
        KeyStore store = (KeyStore) field.get(null);
        for (Certificate c : sent) if (store.getCertificateAlias(c) == null) throw new AssertionError("missing " + c);

        // The library was loaded in Zygote: its pin method is registered, then replaced.
        boolean current = args[1].contains(".internal.");
        Class<?> natives = Class.forName(args[1].substring(0, args[1].indexOf(".org.")) + ".J.N");
        registerPins(natives, current);
        addPin(natives, current);
        expect("pins before", 1, pins());
        expect("replaced", true, replacePins(current));
        addPin(natives, current);
        expect("pins after", 1, pins());
        System.out.println("http_engine add_roots: " + args[1] + " got " + store.size() + " certificates");
    }
}
