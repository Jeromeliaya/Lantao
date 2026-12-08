fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        // Android 15+ 16KB ELF page-size alignment for PT_LOAD segments.
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,max-page-size=16384");
        // Link Android NDK logcat library for __android_log_write.
        println!("cargo:rustc-link-lib=log");
    }
}
