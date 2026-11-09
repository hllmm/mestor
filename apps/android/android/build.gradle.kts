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
        manifestPlaceholders["mestorAppLabel"] = "Mestor probe"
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
    }
}

androidComponents {
    // A production account client requires a separate trust and distribution decision.
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
}

for (variant in listOf("debug", "alphaCandidate")) {
    val capitalized = variant.replaceFirstChar { it.uppercaseChar() }
    val nativeDirectory = layout.buildDirectory.dir("jniLibs/$variant")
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
