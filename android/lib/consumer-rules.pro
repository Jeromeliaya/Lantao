# Keep LantaoProxy class and JNI native methods intact for dynamic symbol resolution
-keep class io.lantao.android.LantaoProxy {
    native <methods>;
}

# Keep ProtectCallback and all concrete/lambda implementations' protect(int) method
# called from native Rust JNI via GetObjectClass + GetMethodID("protect", "(I)Z")
-keep interface io.lantao.android.LantaoProxy$ProtectCallback {
    public boolean protect(int);
}
-keepclassmembers class * implements io.lantao.android.LantaoProxy$ProtectCallback {
    public boolean protect(int);
}
