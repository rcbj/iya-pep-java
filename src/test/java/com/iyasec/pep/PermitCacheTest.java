// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep;

import com.fasterxml.jackson.databind.JsonNode;
import com.iyasec.pep.support.Keys;
import com.iyasec.pep.support.Stub;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The central-mode Permit cache: a bounded LRU with expiry. */
class PermitCacheTest {
    @Test
    void aHitIsMostRecentlyUsedAndAnInsertOverTheCapDropsTheLeastRecentlyUsed() throws Exception {
        try (Stub stub = Stub.start()) {
            PepConfig configuration = central(stub, "lru");
            configuration.permitCacheMs = 60_000;
            configuration.permitCacheMaxEntries = 2;
            Pep pep = Pep.create(configuration);
            try {
                assertTrue(pep.decide(alice(), order("a")).isPermit());
                assertTrue(pep.decide(alice(), order("b")).isPermit());
                assertEquals(2, stub.count("/access/v1/evaluation"));
                // a is used again, so b is now the least recently used.
                assertTrue(pep.decide(alice(), order("a")).isPermit());
                assertEquals(2, stub.count("/access/v1/evaluation"));
                assertTrue(pep.decide(alice(), order("c")).isPermit());
                assertEquals(3, stub.count("/access/v1/evaluation"));
                assertEquals(2, pep.status().permitCacheEntries);
                assertTrue(pep.decide(alice(), order("a")).isPermit());
                assertEquals(3, stub.count("/access/v1/evaluation"), "a was evicted, though more recently used than b");
                assertTrue(pep.decide(alice(), order("b")).isPermit());
                assertEquals(4, stub.count("/access/v1/evaluation"), "b was kept, though least recently used");
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void anExpiredPermitIsDroppedOnReadAndBySweep() throws Exception {
        try (Stub stub = Stub.start()) {
            PepConfig configuration = central(stub, "expiry");
            configuration.permitCacheMs = 200;
            Pep pep = Pep.create(configuration);
            try {
                assertTrue(pep.decide(alice(), order("a")).isPermit());
                assertTrue(pep.decide(alice(), order("b")).isPermit());
                assertTrue(pep.decide(alice(), order("a")).isPermit());
                assertEquals(2, stub.count("/access/v1/evaluation"));
                Thread.sleep(300);
                assertTrue(pep.decide(alice(), order("a")).isPermit());
                assertEquals(3, stub.count("/access/v1/evaluation"), "an expired Permit was answered");
                assertEquals(1, pep.status().permitCacheEntries, "the insert did not sweep the expired b");
                Thread.sleep(300);
                assertEquals(1, pep.status().permitCacheEntries);
                pep.sweepPermits();
                assertEquals(0, pep.status().permitCacheEntries, "the sweep left expired Permits");
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void permitCacheMaxEntriesIsValidated() throws Exception {
        String base = "{\"name\":\"pep-1\",\"assertionKey\":\"/k.pem\",\"mode\":\"central\"";
        assertEquals(10_000L, PepConfig.fromJson(Json.MAPPER.readTree(base + "}"), "https://sts.example", "app").permitCacheMaxEntries);
        assertEquals(1L, PepConfig.fromJson(Json.MAPPER.readTree(base + ",\"permitCacheMaxEntries\":1}"),
                "https://sts.example", "app").permitCacheMaxEntries);
        assertEquals(1_000_000L, PepConfig.fromJson(Json.MAPPER.readTree(base + ",\"permitCacheMaxEntries\":1000000}"),
                "https://sts.example", "app").permitCacheMaxEntries);
        for (String bad : new String[] {"0", "1000001", "-1", "1.5", "\"10\""}) {
            JsonNode section = Json.MAPPER.readTree(base + ",\"permitCacheMaxEntries\":" + bad + "}");
            assertThrows(PepException.class, () -> PepConfig.fromJson(section, "https://sts.example", "app"), bad);
        }
        PepConfig direct = new PepConfig("pep-1", Mode.CENTRAL, "/k.pem", "https://sts.example", "app");
        direct.permitCacheMaxEntries = 0;
        assertThrows(PepException.class, direct::validate);
        assertEquals(0L, direct.copy().permitCacheMaxEntries);
    }

    private static PepConfig central(Stub stub, String tag) {
        PepConfig configuration = new PepConfig(Stub.NAME, Mode.CENTRAL, Keys.keyFile(tag), stub.base, Stub.APP);
        configuration.heartbeatIntervalMs = 1000;
        return configuration;
    }

    private static Subject alice() {
        return Subject.user("alice", Map.<String, JsonNode>of());
    }

    private static Access order(String id) {
        return Access.of("read", "order", id);
    }
}
