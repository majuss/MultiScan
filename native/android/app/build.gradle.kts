plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "io.github.majuss.multiscan.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "io.github.majuss.multiscan"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "2.0.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            // Signed with the debug key until a release keystore is configured.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets["main"].assets.directories.add(layout.buildDirectory.dir("generated/ouiAssets").get().asFile.path)
}

kotlin {
    jvmToolchain(21)
}

// Ship the shared IEEE registry (repo root) as an asset for MAC vendor lookup.
val copyOui by tasks.registering(Copy::class) {
    from(rootProject.file("../../oui.csv"))
    into(layout.buildDirectory.dir("generated/ouiAssets"))
}
tasks.named("preBuild") { dependsOn(copyOui) }

dependencies {
    implementation(project(":core"))
    implementation(libs.kotlinx.coroutines.android)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.viewmodel.compose)
    implementation(libs.lifecycle.runtime.compose)
}
