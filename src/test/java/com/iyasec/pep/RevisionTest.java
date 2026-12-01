// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iyasec.pep.engine.Names;
import com.iyasec.pep.support.Keys;
import com.iyasec.pep.support.Script;
import com.iyasec.pep.support.Stub;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Policy revisions (iya-sts #2352): a {@code local} PEP never installs a set
 * older than the one it holds, keeps the highest revision of each document,
 * learns a higher revision from a {@code 304}, reports it on the heartbeat,
 * and keeps working by sync token alone against a service that sends none.
 * When the service's revision really goes down (a restore, a memory store
 * restarted), three agreeing answers in a row are taken as the new floor.
 */
class RevisionTest {
    private static final String ACTION = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";

    @Test
    void anOlderRevisionArrivingAfterANewerOneIsRefused() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-older"));
            try {
                reply(stub, set("p5", 5L, true, 5L));
                pep.pullNow();
                reply(stub, set("p4", 4L, false, 4L));
                pep.pullNow();
                Status status = pep.status();
                assertEquals("p5", status.syncToken);
                assertEquals(5L, status.policyRevision);
                assertTrue(pep.decide(alice(), on("read")).isPermit(), "the older set replaced the newer one");
                assertEquals(1, status.policySetsRefused);
                assertEquals(0, status.pullFailures);
                assertEquals("", status.lastError);
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void theSameRevisionUnderANewTokenIsInstalledAndTheTokenAdopted() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-same"));
            try {
                reply(stub, set("p5", 5L, true, 5L));
                pep.pullNow();
                // The service moves the token without a new revision for a
                // change that decides nothing (a description, an orphan mark).
                reply(stub, set("p5-described", 5L, true, 5L));
                pep.pullNow();
                Status status = pep.status();
                assertEquals("p5-described", status.syncToken);
                assertEquals(5L, status.policyRevision);
                assertEquals(0, status.policySetsRefused);
                assertEquals("", status.lastError);
                // The next poll sends the adopted token and is answered 304.
                synchronized (stub.script) {
                    stub.script.policyToken = "p5-described";
                    stub.script.policyRevision = 5L;
                }
                pep.pullNow();
                List<com.iyasec.pep.support.Seen> pulls = stub.seen("/xacml/pep/policies");
                assertEquals("\"p5-described\"", pulls.get(pulls.size() - 1).header("If-None-Match"));
                assertEquals("p5-described", pep.status().syncToken);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void aDocumentNeverGoesBackToALowerRevision() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-doc"));
            try {
                reply(stub, set("p5", 5L, true, 5L));
                pep.pullNow();
                // A higher repository revision, but the document at an older one.
                reply(stub, set("p6", 6L, false, 3L));
                pep.pullNow();
                Status status = pep.status();
                assertEquals("p5", status.syncToken);
                assertEquals(5L, status.policyRevision);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
                assertEquals(1, status.policySetsRefused);
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void a304WithAHigherPolicyRevisionRaisesItAndALowerOneDoesNotLowerIt() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-304"));
            try {
                reply(stub, set("p5", 5L, true, 5L));
                pep.pullNow();
                reply(stub, new Script.PolicyReply(304, "p5", 7L, null, null));
                pep.pullNow();
                assertEquals(7L, pep.status().policyRevision);
                assertEquals("p5", pep.status().syncToken);
                reply(stub, new Script.PolicyReply(304, "p5", 6L, null, null));
                pep.pullNow();
                assertEquals(7L, pep.status().policyRevision);
                // A set at 6 is now older than what is held.
                reply(stub, set("p6", 6L, false, 6L));
                pep.pullNow();
                assertEquals("p5", pep.status().syncToken);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
            } finally {
                pep.close();
            }
        }
    }

    /**
     * A restore from backup (or a memory store restarted) takes the service's
     * revision DOWN with its policies. One such answer is refused, as a node
     * a moment behind would be; after three in a row that agree on the
     * revision and the token, the PEP takes the service's set and revision.
     */
    @Test
    void aRestoredLowerRevisionIsAdoptedAfterThreeAgreeingAnswers() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-restore"));
            try {
                reply(stub, set("p9", 9L, true, 9L));
                pep.pullNow();
                for (int answer = 1; answer < 3; answer++) {
                    reply(stub, set("r3", 3L, false, 3L));
                    pep.pullNow();
                    assertEquals("p9", pep.status().syncToken, "answer " + answer);
                    assertEquals(9L, pep.status().policyRevision, "answer " + answer);
                    assertTrue(pep.decide(alice(), on("read")).isPermit(), "answer " + answer);
                }
                reply(stub, set("r3", 3L, false, 3L));
                pep.pullNow();
                Status status = pep.status();
                assertEquals("r3", status.syncToken);
                assertEquals(3L, status.policyRevision);
                assertFalse(pep.decide(alice(), on("read")).isPermit(), "the restored set is not enforced");
                assertEquals(2, status.policySetsRefused);
                assertEquals(0, status.pullFailures);
                assertEquals("", status.lastError);
                // The document revisions were replaced, not max()-merged: the
                // service's next change, at 4, installs at once.
                reply(stub, set("r4", 4L, true, 4L));
                pep.pullNow();
                assertEquals("r4", pep.status().syncToken);
                assertEquals(4L, pep.status().policyRevision);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
                assertEquals(2, pep.status().policySetsRefused);
            } finally {
                pep.close();
            }
        }
    }

    /** The same, when only the documents carry revisions. */
    @Test
    void aRestoredDocumentRevisionIsAdoptedAfterThreeAgreeingAnswers() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-restore-doc"));
            try {
                reply(stub, set("p9", null, true, 9L));
                pep.pullNow();
                for (int answer = 1; answer <= 3; answer++) {
                    assertEquals("p9", pep.status().syncToken, "answer " + answer);
                    reply(stub, set("r3", null, false, 3L));
                    pep.pullNow();
                }
                assertEquals("r3", pep.status().syncToken);
                assertFalse(pep.decide(alice(), on("read")).isPermit());
                assertEquals(2, pep.status().policySetsRefused);
            } finally {
                pep.close();
            }
        }
    }

    /**
     * The race guard holds: a stale answer between newer ones, or stale
     * answers that do not agree with each other, never add up to three.
     */
    @Test
    void staleAnswersThatDoNotAgreeInARowAreStillRefused() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-stale"));
            try {
                reply(stub, set("p9", 9L, true, 9L));
                pep.pullNow();
                for (int round = 0; round < 3; round++) {
                    reply(stub, set("p8", 8L, false, 8L));
                    pep.pullNow();
                    reply(stub, new Script.PolicyReply(304, "p9", 9L, null, null));
                    pep.pullNow();
                }
                reply(stub, set("p8", 8L, false, 8L));
                pep.pullNow();
                reply(stub, set("p8-other", 8L, false, 8L));
                pep.pullNow();
                reply(stub, set("p8", 8L, false, 8L));
                pep.pullNow();
                reply(stub, set("p7", 7L, false, 7L));
                pep.pullNow();
                Status status = pep.status();
                assertEquals("p9", status.syncToken);
                assertEquals(9L, status.policyRevision);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
                assertEquals(7, status.policySetsRefused);
            } finally {
                pep.close();
            }
        }
    }

    /** A restore that changed no policy: the 304's lower revision is taken after three, and not before. */
    @Test
    void a304WithALowerPolicyRevisionLowersItOnlyAfterThreeAgreeingAnswers() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-304-restore"));
            try {
                reply(stub, set("p9", 9L, true, 9L));
                pep.pullNow();
                for (int answer = 1; answer < 3; answer++) {
                    reply(stub, new Script.PolicyReply(304, "p9", 4L, null, null));
                    pep.pullNow();
                    assertEquals(9L, pep.status().policyRevision, "answer " + answer);
                }
                reply(stub, new Script.PolicyReply(304, "p9", 4L, null, null));
                pep.pullNow();
                assertEquals(4L, pep.status().policyRevision);
                assertEquals("p9", pep.status().syncToken);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
                // The service's next change is newer than the new floor, and
                // the document held above it does not refuse it.
                reply(stub, set("p5", 5L, false, 5L));
                pep.pullNow();
                assertEquals("p5", pep.status().syncToken);
                assertEquals(5L, pep.status().policyRevision);
                assertFalse(pep.decide(alice(), on("read")).isPermit());
                assertEquals(0, pep.status().policySetsRefused);
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void theHeartbeatCarriesThePolicyRevisionHeld() throws Exception {
        try (Stub stub = stub()) {
            synchronized (stub.script) {
                stub.script.policyToken = "p9";
                stub.script.policyRevision = 9L;
            }
            Pep pep = Pep.create(config(stub, "rev-beat"));
            try {
                pep.start();
                assertTrue(stub.waitUntil(Duration.ofSeconds(5), seen -> seen.count("/xacml/pep/heartbeat") >= 1));
                JsonNode beat = stub.seen("/xacml/pep/heartbeat").get(0).json();
                assertEquals("p9", beat.get("syncToken").asText());
                assertTrue(beat.get("policyRevision").isIntegralNumber(), beat.toString());
                assertEquals(9L, beat.get("policyRevision").longValue());
                assertEquals(9L, pep.status().policyRevision);
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void aServiceThatSendsNoRevisionsIsFollowedByItsTokenAsBefore() throws Exception {
        try (Stub stub = stub()) {
            Pep pep = Pep.create(config(stub, "rev-none"));
            try {
                pep.start();
                assertTrue(stub.waitUntil(Duration.ofSeconds(5), seen -> seen.count("/xacml/pep/heartbeat") >= 1));
                JsonNode beat = stub.seen("/xacml/pep/heartbeat").get(0).json();
                assertFalse(beat.has("policyRevision"), beat.toString());
                assertNull(pep.status().policyRevision);
                // Any new token is installed, whatever it is, as before.
                reply(stub, set("p0", null, false, null));
                pep.pullNow();
                assertEquals("p0", pep.status().syncToken);
                assertFalse(pep.decide(alice(), on("read")).isPermit());
                reply(stub, set("p1", null, true, null));
                pep.pullNow();
                assertEquals("p1", pep.status().syncToken);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
                assertNull(pep.status().policyRevision);
                assertEquals(0, pep.status().policySetsRefused);
            } finally {
                pep.close();
            }
        }
    }

    @Test
    void a503WithRetryAfterKeepsTheHeldSetAndPullsAgainSoon() throws Exception {
        try (Stub stub = stub()) {
            PepConfig configuration = config(stub, "rev-503");
            configuration.pollIntervalMs = 60_000;
            configuration.heartbeatIntervalMs = 60_000;
            Pep pep = Pep.create(configuration);
            try {
                synchronized (stub.script) {
                    stub.script.policyToken = "p5";
                    stub.script.policyRevision = 5L;
                }
                pep.start();
                reply(stub, new Script.PolicyReply(503, "", null, null,
                        List.<String[]>of(new String[] {"Retry-After", "1"})));
                pep.pullNow();
                Status status = pep.status();
                assertEquals("p5", status.syncToken);
                assertEquals(5L, status.policyRevision);
                assertTrue(pep.decide(alice(), on("read")).isPermit());
                assertEquals(1, status.pullsDeferred);
                assertEquals(0, status.pullFailures);
                assertEquals("", status.lastError);
                // The worker asks again after Retry-After, long before the
                // minute's poll, and finds the newer set.
                synchronized (stub.script) {
                    stub.script.policies.clear();
                    stub.script.policies.add(orders("p7", false, 7L));
                    stub.script.policyToken = "p7";
                    stub.script.policyRevision = 7L;
                }
                assertTrue(stub.waitUntil(Duration.ofSeconds(6), seen -> "p7".equals(pep.status().syncToken)),
                        "the deferred pull was not retried");
                assertEquals(7L, pep.status().policyRevision);
            } finally {
                pep.close();
            }
        }
    }

    /**
     * Two pulls released together, one bringing revision N and one N-1, in
     * either order, over many rounds: the PEP always ends on N.
     */
    @Test
    void concurrencyParallelInstallsOfTwoRevisionsAlwaysEndOnTheNewer() throws Exception {
        try (Stub stub = Stub.startPooled()) {
            synchronized (stub.script) {
                stub.script.policies.add(orders("p0", true, 1L));
                stub.script.policyToken = "p0";
                stub.script.policyRevision = 1L;
                stub.script.catalogueRows.add(Json.MAPPER.createObjectNode()
                        .put("object", "subject").put("property", "acr").put("attributeId", "urn:example:acr"));
            }
            Pep pep = Pep.create(config(stub, "rev-conc"));
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                pep.pullNow();
                int rounds = 200;
                for (int round = 0; round < rounds; round++) {
                    long newer = 10L + 2L * round;
                    Script.PolicyReply high = set("t" + newer, newer, true, newer);
                    Script.PolicyReply low = set("t" + (newer - 1), newer - 1, false, newer - 1);
                    synchronized (stub.script) {
                        if (round % 2 == 0) {
                            stub.script.policyReplies.add(low);
                            stub.script.policyReplies.add(high);
                        } else {
                            stub.script.policyReplies.add(high);
                            stub.script.policyReplies.add(low);
                        }
                    }
                    CyclicBarrier barrier = new CyclicBarrier(2);
                    List<Future<?>> pulls = new ArrayList<>();
                    for (int t = 0; t < 2; t++) {
                        pulls.add(pool.submit(() -> {
                            barrier.await(10, TimeUnit.SECONDS);
                            pep.pullNow();
                            return null;
                        }));
                    }
                    for (Future<?> pull : pulls) {
                        pull.get(10, TimeUnit.SECONDS);
                    }
                    Status status = pep.status();
                    assertEquals("t" + newer, status.syncToken, "round " + round + " ended on the older set");
                    assertEquals(newer, status.policyRevision, "round " + round);
                    assertTrue(pep.decide(alice(), on("read")).isPermit(), "round " + round);
                }
            } finally {
                pool.shutdownNow();
                pep.close();
            }
        }
    }

    private static void reply(Stub stub, Script.PolicyReply reply) {
        synchronized (stub.script) {
            stub.script.policyReplies.add(reply);
        }
    }

    /** A 200 with the one root policy, {@code read} permitted or not, at the given revisions (null: none sent). */
    private static Script.PolicyReply set(String token, Long revision, boolean readAllowed, Long documentRevision) {
        return new Script.PolicyReply(200, token, revision, List.of(orders(token, readAllowed, documentRevision)), null);
    }

    private static Stub stub() {
        Stub stub = Stub.start();
        synchronized (stub.script) {
            stub.script.policies.add(orders("p1", true, null));
            stub.script.catalogueRows.add(Json.MAPPER.createObjectNode()
                    .put("object", "subject").put("property", "acr").put("attributeId", "urn:example:acr"));
        }
        return stub;
    }

    private static PepConfig config(Stub stub, String tag) {
        PepConfig configuration = new PepConfig(Stub.NAME, Mode.LOCAL, Keys.keyFile(tag), stub.base, Stub.APP);
        configuration.heartbeatIntervalMs = 1000;
        return configuration;
    }

    private static Subject alice() {
        return Subject.user("alice", Map.<String, JsonNode>of());
    }

    private static Access on(String action) {
        return Access.of(action, "order", "42");
    }

    private static JsonNode orders(String version, boolean readAllowed, Long revision) {
        String read = readAllowed
                ? "<Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf><Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\""
                + Names.STRING + "\">read</AttributeValue><AttributeDesignator Category=\"" + ACTION
                + "\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"" + Names.STRING
                + "\" MustBePresent=\"false\"/></Match></AllOf></AnyOf></Target></Rule>"
                : "";
        String document = "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\"><Target/>"
                + read + "</Policy>";
        ObjectNode node = Json.object();
        node.put("name", "orders");
        node.put("policyId", "orders");
        node.put("kind", "Policy");
        node.put("version", version);
        node.put("combiningAlgId", "urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit");
        node.put("isRoot", true);
        node.put("description", "");
        node.put("document", document);
        if (revision != null) {
            node.put("revision", revision.longValue());
        }
        return node;
    }
}
