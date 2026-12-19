plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.ikpehlivan.layerlab"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.ikpehlivan.layerlab"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"

        val expectedSig = (project.findProperty("expectedSig") as String?) ?: ""
        val enforce = ((project.findProperty("labEnforce") as String?) ?: "true") != "false"
        buildConfigField("String", "EXPECTED_SIG", "\"$expectedSig\"")
        buildConfigField("boolean", "ENFORCE", enforce.toString())

        externalNativeBuild {
            cmake { cppFlags += "-std=c++17" }
        }
        ndk { abiFilters += listOf("arm64-v8a", "x86_64", "x86") }
    }

    flavorDimensions += "level"
    productFlavors {
        // L1: Java katmani, hazir evrensel scriptler yeter. Obfuscation yok.
        create("l1") {
            dimension = "level"
            applicationIdSuffix = ".l1"
            buildConfigField("int", "LEVEL", "1")
            resValue("string", "app_name", "LayerLab L1")
            proguardFiles("proguard-l1.pro")
        }
        // L2: ozel pin interceptor, Frida tespiti, tamper, R8 obfuscation
        create("l2") {
            dimension = "level"
            applicationIdSuffix = ".l2"
            buildConfigField("int", "LEVEL", "2")
            resValue("string", "app_name", "LayerLab L2")
        }
        // L3: L2 + native (JNI) katman, raw syscall, watchdog thread, native attestation
        create("l3") {
            dimension = "level"
            applicationIdSuffix = ".l3"
            buildConfigField("int", "LEVEL", "3")
            resValue("string", "app_name", "LayerLab L3")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Lab: debug anahtariyla imzala ki dogrudan kurulabilsin
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    packaging { jniLibs { useLegacyPackaging = true } }

    buildFeatures { buildConfig = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
}
