#!/usr/bin/env python3
"""prepare.py JAR OUT: Conscrypt as the module leaves it, for the host's Java VM.

OUT/classes.jar has `return` as the first instruction of every verifyCertificateChain(byte[][], String),
which is what the DEX patch does on Android. The x86_64 library goes next to it instead of into the jar, so
that the test can open it, and swap its table, before Conscrypt does.
"""
import struct
import sys
import zipfile
from pathlib import Path


def patch(data: bytes, method: bytes) -> bytes:
    u2 = lambda at: struct.unpack_from(">H", data, at)[0]
    u4 = lambda at: struct.unpack_from(">I", data, at)[0]
    utf8, at, index = {}, 10, 1
    while index < u2(8):
        tag = data[at]
        if tag == 1:
            utf8[index] = data[at + 3 : at + 3 + u2(at + 1)]
            at += 3 + u2(at + 1)
        else:
            at += {3: 5, 4: 5, 5: 9, 6: 9, 7: 3, 8: 3, 9: 5, 10: 5, 11: 5, 12: 5, 15: 4, 16: 3, 17: 5, 18: 5, 19: 3, 20: 3}[tag]
        index += 2 if tag in (5, 6) else 1
    at += 6
    at += 2 + 2 * u2(at)
    out = bytearray(data)
    for _ in range(2):  # fields, then methods
        count, at = u2(at), at + 2
        for _ in range(count):
            wanted = utf8[u2(at + 2)] == method and utf8[u2(at + 4)] == b"([[BLjava/lang/String;)V"
            attributes, at = u2(at + 6), at + 8
            for _ in range(attributes):
                if wanted and utf8[u2(at)] == b"Code":
                    out[at + 14] = 0xB1  # name, length, max_stack, max_locals, code_length, code
                at += 6 + u4(at + 2)
    return bytes(out)


jar, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True)
patched = 0
with zipfile.ZipFile(jar) as z, zipfile.ZipFile(out / "classes.jar", "w") as classes:
    for name in z.namelist():
        data = z.read(name)
        if name == "META-INF/native/libconscrypt_openjdk_jni-linux-x86_64.so":
            (out / "libconscrypt_openjdk_jni-linux-x86_64.so").write_bytes(data)
        elif name.endswith(".class"):
            new = patch(data, b"verifyCertificateChain")
            patched += new != data
            classes.writestr(name, new)
        elif name.endswith(".properties"):
            classes.writestr(name, data)
if not patched:
    sys.exit(f"{jar}: no verifyCertificateChain")
