/*
 * Copyright (c) 2026 Paralino
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Portions derived from Lazysodium (Terl Tech Ltd).
 */

plugins {
    id("com.android.library")
}

android {
    namespace = "app.paralino.parasodium"
    compileSdk = parasodiumlibs.versions.compileSdk.get().toInt()

    defaultConfig {
        minSdk = parasodiumlibs.versions.minSdk.get().toInt()
        multiDexEnabled = true
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    sourceSets {
        getByName("main") {
            jniLibs.directories.add("src/main/jniLibs")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }

    packaging {
        jniLibs {
            keepDebugSymbols += setOf("**/libsodium.so")
        }
    }

    testOptions {
        animationsDisabled = true
        execution = "ANDROIDX_TEST_ORCHESTRATOR"
    }
}

kotlin {
    jvmToolchain(21)
}

tasks.withType<Test>().configureEach {
    testLogging {
        events("started", "skipped", "passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showStandardStreams = true
    }
}

// Used by CI to download every dependency up front to prefill cache for all the runners
tasks.register("resolveAllDependencies") {
    notCompatibleWithConfigurationCache("Resolves configurations at execution time")
    doLast {
        // Lenient: Only download errors should fail the task.
        val downloadFailures = configurations
            .filter { it.isCanBeResolved }
            .flatMap { configuration ->
                configuration.incoming.artifactView { isLenient = true }.artifacts.failures
                    .filter { failure ->
                        generateSequence(failure) { it.cause }
                            .any { it.message.orEmpty().contains("Could not GET") }
                    }
                    .map { "${configuration.name}: ${it.message}" }
            }
        check(downloadFailures.isEmpty()) {
            downloadFailures.joinToString("\n", prefix = "Dependency downloads failed:\n")
        }
    }
}

dependencies {
    implementation(parasodiumlibs.kotlin.stdlib)
    implementation(parasodiumlibs.java.jna) {
        artifact { type = "aar" }
    }
    androidTestImplementation(parasodiumlibs.androidx.test.core)
    androidTestImplementation(parasodiumlibs.androidx.test.ext.junit)
    androidTestImplementation(parasodiumlibs.androidx.test.rules)
    androidTestImplementation(parasodiumlibs.androidx.test.runner)
    androidTestUtil(parasodiumlibs.androidx.test.orchestrator)
}
