plugins {
    // AGP 9 compiles Kotlin itself, so there is no separate Kotlin plugin.
    id("com.android.library") version "9.5.3"
    `maven-publish`
}

group = "com.oriel"
version = Regex("""(?m)^\[workspace\.package]\nversion = "(.+)"$""")
    .find(file("../../Cargo.toml").readText())!!.groupValues[1]

// `build.sh` writes both.
val generated = layout.buildDirectory.dir("core")

android {
    namespace = "com.oriel.core"
    compileSdk = 37

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }

    sourceSets.named("main") {
        kotlin.directories.add(generated.get().dir("kotlin").asFile.path)
        jniLibs.directories.add(generated.get().dir("jni").asFile.path)
    }

    publishing {
        singleVariant("release")
    }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("androidx.annotation:annotation:1.10.0")
}

publishing {
    publications.register<MavenPublication>("release") {
        artifactId = "oriel-core-android"
        afterEvaluate { from(components["release"]) }
    }
    repositories.maven(layout.buildDirectory.dir("repository")) { name = "release" }
}
