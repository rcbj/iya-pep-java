// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iyasec.pep.support.Keys;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PepConfigTest {
    @Test
    void aSectionReadsWithDefaultsAndRefusesUnknownMembers() throws Exception {
        PepConfig defaults = PepConfig.fromJson(Json.MAPPER.readTree("{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\"}"),
                "https://sts.example/realm/r1/", "app");
        assertEquals(Mode.LOCAL, defaults.mode);
        PepConfig central = PepConfig.fromJson(
                Json.MAPPER.readTree("{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\",\"mode\":\"central\"}"),
                "https://sts.example/realm/r1/", "app");
        assertEquals(PepConfig.DEFAULT_CLIENT_ID, central.clientId);
        assertEquals("https://sts.example/realm/r1", central.base());
        assertEquals("r1", central.realm());
        assertEquals(300_000L, central.fallbackPollMs);
        PepException err = assertThrows(PepException.class, () -> PepConfig.fromJson(
                Json.MAPPER.readTree("{\"name\":\"p\",\"assertionKey\":\"k\",\"polIntervalMs\":5}"), "https://s", "a"));
        assertTrue(err.detail().contains("polIntervalMs"), err.detail());
    }

    @Test
    void badValuesAreRefused() throws Exception {
        assertThrows(PepException.class, () -> read(extra("mode", "remote")));
        assertThrows(PepException.class, () -> read(extra("name", "a b")));
        assertThrows(PepException.class, () -> read(extra("pdpUrl", "ftp://x")));
        assertThrows(PepException.class, () -> read(number("pollIntervalMs", 10)));
        assertThrows(PepException.class, () -> read(number("permitCacheMs", 120000)));
        assertThrows(PepException.class, () -> read(extra("application", "")));
        PepConfig bare = read(Json.object());
        assertEquals("", bare.realm());
    }

    @Test
    void aNumberMustBeAJsonInteger() throws Exception {
        // Rust reads each with as_u64(), which refuses every JSON float,
        // an integral one such as 15000.0 included.
        for (String text : new String[] {"15000.0", "1.5e4", "15000.5", "-1", "\"15000\"", "true",
                "99999999999999999999999"}) {
            ObjectNode section = Json.object();
            section.put("name", "pep-1");
            section.put("assertionKey", "/k.pem");
            section.set("pollIntervalMs", Json.MAPPER.readTree(text));
            PepException err = assertThrows(PepException.class,
                    () -> PepConfig.fromJson(section, "https://sts.example", "app"), text);
            assertTrue(err.detail().contains("pollIntervalMs"), err.detail());
        }
        ObjectNode section = Json.object();
        section.put("name", "pep-1");
        section.put("assertionKey", "/k.pem");
        section.set("pollIntervalMs", Json.MAPPER.readTree("15000"));
        assertEquals(15_000L, PepConfig.fromJson(section, "https://sts.example", "app").pollIntervalMs);
    }

    @Test
    void theConfigurationInForceCannotBeChangedAfterCreate() throws Exception {
        PepConfig given = new PepConfig("pep-copy", Mode.LOCAL, Keys.keyFile("config-copy"), "https://sts.example", "app");
        given.supportedObligations.add("urn:example:log");
        try (Pep pep = Pep.create(given)) {
            // The caller's object, changed after validation.
            given.mode = Mode.CENTRAL;
            given.permitCacheMs = 60_000;
            given.name = "bad name";
            given.supportedObligations.add("urn:example:other");
            PepConfig held = pep.config();
            assertEquals(Mode.LOCAL, held.mode);
            assertEquals(0, held.permitCacheMs);
            assertEquals("pep-copy", held.name);
            assertEquals(java.util.List.of("urn:example:log"), held.supportedObligations);
            assertEquals(Mode.LOCAL, pep.status().mode);
            // What config() hands out is a copy too.
            held.mode = Mode.CENTRAL;
            held.supportedObligations.clear();
            assertNotSame(held, pep.config());
            assertEquals(Mode.LOCAL, pep.config().mode);
            assertEquals(java.util.List.of("urn:example:log"), pep.config().supportedObligations);
        }
    }

    private static PepConfig read(ObjectNode extra) throws PepException {
        ObjectNode section = Json.object();
        section.put("name", "pep-1");
        section.put("assertionKey", "/k.pem");
        section.put("mode", "central");
        extra.fields().forEachRemaining(field -> section.set(field.getKey(), field.getValue()));
        return PepConfig.fromJson(section, "https://sts.example", "app");
    }

    private static ObjectNode extra(String key, String value) {
        ObjectNode node = Json.object();
        node.put(key, value);
        return node;
    }

    private static ObjectNode number(String key, long value) {
        ObjectNode node = Json.object();
        node.put(key, value);
        return node;
    }
}
