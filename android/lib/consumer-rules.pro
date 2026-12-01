# Keep OtterProxy class and JNI native methods intact for dynamic symbol resolution
-keep class io.otterproxy.android.OtterProxy {
    native <methods>;
}

# Keep ProtectCallback and all concrete/lambda implementations' protect(int) method
# called from native Rust JNI via GetObjectClass + GetMethodID("protect", "(I)Z")
-keep interface io.otterproxy.android.OtterProxy$ProtectCallback {
    public boolean protect(int);
}
-keepclassmembers class * implements io.otterproxy.android.OtterProxy$ProtectCallback {
    public boolean protect(int);
}
