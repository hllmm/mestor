plugins {
    id("com.android.application") version "8.7.3"
}

android {
    namespace = "org.mestor.probe"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    ndkVersion = "27.0.12077973"

    defaultConfig {
        applicationId = "org.mestor.probe"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }
}

val verifyNativeLibraries by tasks.registering {
    doLast {
        for (abi in listOf("arm64-v8a", "x86_64")) {
            check(file("src/main/jniLibs/$abi/libmestor_platform_probe.so").isFile) {
                "Missing $abi probe. Run tools/validation/build-android.ps1 from the repository root."
            }
        }
    }
}

tasks.named("preBuild") {
    dependsOn(verifyNativeLibraries)
}
