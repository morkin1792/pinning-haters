# MINIFY=1 ./build_manual.sh: R8 renames the libraries (OkHttp, Okio, the Kotlin stdlib) the way a
# release build does, and leaves the app's own classes alone so the checks and JNI names survive.
-keep class dev.pinninghaters.testapp.** { *; }
# Cronet's native side calls into these by name, and protobuf-lite reads its fields by reflection.
-keep class org.chromium.** { *; }
-keep class J.N { *; }
-keep class com.google.protobuf.** { *; }
-keep class org.conscrypt.** { *; }
-dontwarn **
