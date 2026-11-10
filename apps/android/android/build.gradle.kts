plugins {
    id("com.android.application") version "8.7.3"
}

val releaseAccounts = providers.gradleProperty("mestorReleaseAccounts").orNull == "true"
val releaseTrustSha256 = providers.gradleProperty("mestorReleaseTrustSha256").orElse("").get()
require(!releaseAccounts || releaseTrustSha256.matches(Regex("[0-9a-f]{64}"))) {
    "Release assembly requires the reviewed trust SHA-256. Use build-android.ps1 -ReleaseAccounts."
}
val releaseNativePath = "jniLibs/release/$releaseTrustSha256"

android {
    namespace = "org.mestor.probe"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    ndkVersion = "27.0.12077973"

    defaultConfig {
        applicationId = if (releaseAccounts) "org.mestor.app" else "org.mestor.probe"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        manifestPlaceholders["mestorAppLabel"] = if (releaseAccounts) "Mestor" else "Mestor probe"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    buildTypes {
        create("alphaCandidate") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".candidate"
            manifestPlaceholders["mestorAppLabel"] = "Mestor alpha candidate"
        }
    }

    sourceSets {
        getByName("main").jniLibs.setSrcDirs(emptyList<String>())
        getByName("debug").jniLibs.srcDir(layout.buildDirectory.dir("jniLibs/debug"))
        getByName("alphaCandidate").jniLibs.srcDir(layout.buildDirectory.dir("jniLibs/alphaCandidate"))
        getByName("release").jniLibs.srcDir(layout.buildDirectory.dir(releaseNativePath))
    }
}

androidComponents {
    beforeVariants { variant ->
        variant.enable = (variant.buildType == "release") == releaseAccounts
    }
}

for (variant in if (releaseAccounts) listOf("release") else listOf("debug", "alphaCandidate")) {
    val capitalized = variant.replaceFirstChar { it.uppercaseChar() }
    val nativeDirectory = layout.buildDirectory.dir(if (variant == "release") releaseNativePath else "jniLibs/$variant")
    val verifyNativeLibraries = tasks.register("verify${capitalized}NativeLibraries") {
        doLast {
            for (abi in listOf("arm64-v8a", "x86_64")) {
                check(nativeDirectory.get().file("$abi/libmestor_platform_probe.so").asFile.isFile) {
                    "Missing $abi for $variant. Run tools/validation/build-android.ps1 for this variant."
                }
            }
        }
    }
    tasks.matching { it.name == "pre${capitalized}Build" }.configureEach {
        dependsOn(verifyNativeLibraries)
    }
}
