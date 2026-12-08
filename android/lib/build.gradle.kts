plugins {
    id("com.android.library") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}

group = "io.otterproxy"
version = "0.2.7"

android {
    namespace = "io.otterproxy.android"
    compileSdk = 35

    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")

        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            // Keep .so uncompressed and 16KB-aligned in APK/AAB for Android 15+ devices.
            useLegacyPackaging = false
        }
    }
}

dependencies {
    // Zero third-party Android dependencies: uses only Kotlin stdlib and Android SDK APIs.
}
