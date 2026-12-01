plugins {
    id("org.jetbrains.kotlin.jvm")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    // X25519 en Ed25519: dezelfde curve-wiskunde als libsodium en CryptoKit.
    // Bewust geen Android-keystore- of Play-Services-afhankelijkheid in de kern,
    // zodat hij ook op een gewone JVM te testen is.
    api("org.bouncycastle:bcprov-jdk18on:1.79")
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.3")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}
