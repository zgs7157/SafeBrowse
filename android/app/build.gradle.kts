import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val keystorePropsFile = rootProject.file("keystore.properties")
val keystoreProps = Properties().apply {
    if (keystorePropsFile.exists()) {
        keystorePropsFile.inputStream().use { load(it) }
    }
}
val hasKeystore = keystoreProps.getProperty("storeFile")?.let {
    rootProject.file(it).exists()
} == true

android {
    namespace = "com.zgs7157.safebrowse"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.zgs7157.safebrowse"
        minSdk = 24
        targetSdk = 35
        versionCode = 3
        versionName = "1.0.2"
        resourceConfigurations += listOf("zh", "en")
    }

    signingConfigs {
        if (hasKeystore) {
            create("release") {
                storeFile = rootProject.file(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
                // 显式打开 v1(JAR) 签名：AGP 在 minSdk>=24 时默认只留 v2，
                // 这里补上 v1，方便老工具/加固检测逐层验签，v2 也保留。
                enableV1Signing = true
                enableV2Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            if (hasKeystore) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            applicationIdSuffix = ".debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    packaging {
        resources.excludes += setOf("META-INF/*.kotlin_module")
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.test:core:1.6.1")
}

// 把 data/ 下的情报库同步进 assets（每次构建前跑）。
// 找不到 python 就跳过 —— 仓库里已经带了一份生成好的 domains.dat，
// 只有当你要更新情报库时才需要重新生成。
tasks.register("syncIntel") {
    doLast {
        val root = rootProject.projectDir.parentFile
        val script = File(root, "tools/build_domain_db.py")
        if (!script.exists()) {
            logger.lifecycle("没找到 tools/build_domain_db.py，跳过情报库同步")
            return@doLast
        }
        val python = listOf(
            System.getenv("PYTHON") ?: "python",
            "C:\\Python314\\python.exe"
        ).firstOrNull { candidate ->
            runCatching {
                ProcessBuilder(candidate, "--version")
                    .redirectErrorStream(true)
                    .start()
                    .waitFor() == 0
            }.getOrDefault(false)
        }
        if (python == null) {
            logger.lifecycle("没找到 python，跳过情报库同步（用仓库里的 domains.dat）")
            return@doLast
        }
        val code = ProcessBuilder(python, script.absolutePath)
            .directory(root)
            .redirectErrorStream(true)
            .start()
            .also { it.inputStream.readBytes() }
            .waitFor()
        logger.lifecycle("情报库同步完成，exit=$code")
    }
}

tasks.named("preBuild") {
    dependsOn("syncIntel")
}
