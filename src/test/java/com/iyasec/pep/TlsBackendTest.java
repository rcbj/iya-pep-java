// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep;

import com.iyasec.pep.http.HttpClient;
import com.iyasec.pep.support.Keys;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code tlsCa}: a real trust anchor is taken, text that is not a
 * certificate is refused at construction, before anything is dialled.
 * {@code tls/isrg-root-x1.pem} and {@code isrg-root-x2.pem} are Let's
 * Encrypt's public ISRG Root X1 and X2. The Rust reference's
 * tests/tls_backend.rs.
 */
class TlsBackendTest {
    private static final AtomicInteger NEXT = new AtomicInteger();

    private static PepConfig config(String ca) {
        // A key file of its own per call, as in the Rust reference.
        PepConfig c = new PepConfig("pep-tls", Mode.CENTRAL, Keys.keyFile("tls-" + NEXT.getAndIncrement()),
                "https://pdp.invalid", "app");
        c.tlsCa = ca;
        return c;
    }

    private static String fixture(String name) throws IOException {
        try (InputStream in = TlsBackendTest.class.getResourceAsStream("/tls/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
        }
    }

    @Test
    void aRealTrustAnchorIsTakenAndTwoAreToo() throws Exception {
        String root = fixture("isrg-root-x1.pem");
        String other = fixture("isrg-root-x2.pem");
        try (Pep pep = Pep.create(config(root))) {
            assertEquals(Mode.CENTRAL, pep.config().mode, "one anchor");
        }
        try (Pep pep = Pep.create(config(root + "\n" + other))) {
            assertEquals(Mode.CENTRAL, pep.config().mode, "two anchors in one file");
        }
        try (Pep pep = Pep.create(config(root + "\n" + root))) {
            assertEquals(Mode.CENTRAL, pep.config().mode, "a repeated anchor is taken once, not refused");
        }
        try (Pep pep = Pep.create(config(""))) {
            assertEquals(Mode.CENTRAL, pep.config().mode, "no tlsCa: the platform's own roots");
        }
    }

    @Test
    void whatIsNotACertificateIsRefusedBeforeAnythingIsDialled() {
        PepException noBlock = assertThrows(PepException.class, () -> Pep.create(config("not a certificate")));
        assertTrue(noBlock.getMessage().contains("tlsCa"), noBlock.getMessage());
        String broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        PepException bad = assertThrows(PepException.class, () -> Pep.create(config(broken)));
        assertTrue(bad.getMessage().contains("tlsCa"), bad.getMessage());
    }

    @Test
    void theUserAgentCarriesTheVersionFile() throws Exception {
        // VERSION at the repository root is the one source; the build copies
        // it into the jar, and the User-Agent and the registration read it.
        String version = Files.readString(Path.of("VERSION"), StandardCharsets.UTF_8).trim();
        assertTrue(!version.isEmpty());
        assertEquals(version, HttpClient.VERSION);
        assertEquals("iya-pep-java/" + version, HttpClient.USER_AGENT);
    }
}
