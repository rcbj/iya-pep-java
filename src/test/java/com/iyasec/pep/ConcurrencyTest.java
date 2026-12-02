// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep;

import com.fasterxml.jackson.databind.JsonNode;
import com.iyasec.pep.support.Keys;
import com.iyasec.pep.support.Stub;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The PEP is one object shared by every request thread of its host. These
 * tests drive it from many threads at once, released together by a barrier,
 * against a stub that answers concurrently.
 */
class ConcurrencyTest {
    private static final int THREADS = 16;

    @Test
    void concurrencyParallelDecidesEachGetTheirOwnSubjectsAnswer() throws Exception {
        try (Stub stub = Stub.startPooled()) {
            synchronized (stub.script) {
                // Even-numbered users are permitted, odd ones denied.
                stub.script.evaluator = body -> {
                    String id = body.path("subject").path("id").asText();
                    int n = Integer.parseInt(id.substring(1));
                    return Json.MAPPER.createObjectNode().put("decision", n % 2 == 0);
                };
            }
            PepConfig configuration = central(stub, "conc-subjects");
            configuration.permitCacheMs = 60_000;
            Pep pep = Pep.create(configuration);
            ExecutorService pool = Executors.newFixedThreadPool(THREADS);
            try {
                AtomicInteger wrong = new AtomicInteger();
                for (int round = 0; round < 5; round++) {
                    CyclicBarrier barrier = new CyclicBarrier(THREADS);
                    List<Future<?>> futures = new ArrayList<>();
                    for (int t = 0; t < THREADS; t++) {
                        int me = t;
                        futures.add(pool.submit(() -> {
                            barrier.await();
                            for (int i = 0; i < 40; i++) {
                                int user = (me * 7 + i) % 32;
                                Decision decision = pep.decide(Subject.user("u" + user, Map.of()), Access.of("read", "order", "42"));
                                Decision.Kind expected = user % 2 == 0 ? Decision.Kind.PERMIT : Decision.Kind.DENY;
                                if (decision.kind() != expected) {
                                    wrong.incrementAndGet();
                                }
                            }
                            return null;
                        }));
                    }
                    for (Future<?> future : futures) {
                        future.get(30, TimeUnit.SECONDS);
                    }
                }
                assertEquals(0, wrong.get(), "a subject was answered with another subject's decision");
                Status status = pep.status();
                assertTrue(status.permitCacheHits > 0, "the Permit cache was never hit");
                assertTrue(status.permitCacheEntries <= 16, "only the 16 permitted users are cached: " + status.permitCacheEntries);
            } finally {
                pool.shutdownNow();
                pep.close();
            }
        }
    }

    @Test
    void concurrencyAPolicyEventDuringADecideLeavesNoStalePermit() throws Exception {
        try (Stub stub = Stub.startPooled()) {
            PepConfig configuration = central(stub, "conc-stale");
            configuration.permitCacheMs = 60_000;
            Pep pep = Pep.create(configuration);
            CountDownLatch arrived = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            AtomicBoolean first = new AtomicBoolean(true);
            stub.beforeSend = seen -> {
                if (seen.path.endsWith("/access/v1/evaluation") && first.compareAndSet(true, false)) {
                    arrived.countDown();
                    await(release);
                }
            };
            ExecutorService pool = Executors.newSingleThreadExecutor();
            try {
                Future<Decision> inFlight = pool.submit(() -> pep.decide(alice(), read42()));
                assertTrue(arrived.await(10, TimeUnit.SECONDS));
                // The policy changes while the Permit is on its way back.
                assertTrue(pep.onPolicyEvent(null));
                synchronized (stub.script) {
                    stub.script.evaluationBody = Json.MAPPER.createObjectNode().put("decision", false);
                }
                release.countDown();
                assertEquals(Decision.Kind.PERMIT, inFlight.get(10, TimeUnit.SECONDS).kind());
                Decision after = pep.decide(alice(), read42());
                assertEquals(Decision.Kind.DENY, after.kind(), "a Permit asked for before the policy change was answered from the cache");
                assertEquals(2, stub.count("/access/v1/evaluation"));
            } finally {
                release.countDown();
                pool.shutdownNow();
                pep.close();
            }
        }
    }

    @Test
    void concurrencyConcurrentPullsNeverInstallAnOlderPolicy() throws Exception {
        try (Stub stub = Stub.startPooled()) {
            Pep pep = Pep.create(central(stub, "conc-pulls"));
            CountDownLatch arrived = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            AtomicBoolean first = new AtomicBoolean(true);
            stub.beforeSend = seen -> {
                if (seen.path.endsWith("/xacml/pep/authzen-catalogue") && first.compareAndSet(true, false)) {
                    arrived.countDown();
                    await(release);
                }
            };
            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                // The slow pull asks while c1 is current, and is held.
                Future<?> slow = pool.submit(() -> {
                    pep.pullNow();
                    return null;
                });
                assertTrue(arrived.await(10, TimeUnit.SECONDS));
                synchronized (stub.script) {
                    stub.script.catalogueToken = "c2";
                }
                // The second pull starts after the change; it must be the one that lands.
                Future<?> fast = pool.submit(() -> {
                    pep.pullNow();
                    return null;
                });
                Thread.sleep(300);
                release.countDown();
                slow.get(10, TimeUnit.SECONDS);
                fast.get(10, TimeUnit.SECONDS);
                assertEquals("c2", pep.status().catalogueToken, "an older pull installed its answer over a newer one");
            } finally {
                release.countDown();
                pool.shutdownNow();
                pep.close();
            }
        }
    }

    @Test
    void concurrencyThePermitCacheIsBounded() throws Exception {
        try (Stub stub = Stub.startPooled()) {
            PepConfig configuration = central(stub, "conc-bound");
            configuration.permitCacheMs = 60_000;
            configuration.permitCacheMaxEntries = 50;
            Pep pep = Pep.create(configuration);
            ExecutorService pool = Executors.newFixedThreadPool(8);
            try {
                CyclicBarrier barrier = new CyclicBarrier(8);
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < 8; t++) {
                    int me = t;
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        for (int i = 0; i < 40; i++) {
                            assertTrue(pep.decide(alice(), Access.of("read", "order", me + "-" + i)).isPermit());
                        }
                        return null;
                    }));
                }
                for (Future<?> future : futures) {
                    future.get(30, TimeUnit.SECONDS);
                }
                int entries = pep.status().permitCacheEntries;
                assertEquals(50, entries, "the Permit cache is full and no fuller");
            } finally {
                pool.shutdownNow();
                pep.close();
            }
        }
    }

    @Test
    void concurrencyStartAndStopFromManyThreadsLeaveOneWorkingWorker() throws Exception {
        try (Stub stub = Stub.startPooled()) {
            PepConfig configuration = central(stub, "conc-lifecycle");
            Pep pep = Pep.create(configuration);
            long baseline = workers();
            int threads = 8;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            try {
                CyclicBarrier barrier = new CyclicBarrier(threads);
                List<Future<?>> futures = new ArrayList<>();
                for (int t = 0; t < threads; t++) {
                    int me = t;
                    futures.add(pool.submit(() -> {
                        barrier.await();
                        for (int i = 0; i < 15; i++) {
                            if ((me + i) % 2 == 0) {
                                pep.start();
                            } else {
                                pep.stop();
                            }
                        }
                        return null;
                    }));
                }
                for (Future<?> future : futures) {
                    future.get(60, TimeUnit.SECONDS);
                }
                pep.start();
                assertTrue(pep.status().running);
                // The worker that start() left must be alive and answering events.
                int before = stub.count("/xacml/pep/authzen-catalogue");
                assertTrue(pep.onPolicyEvent(null));
                assertTrue(stub.waitUntil(Duration.ofSeconds(5), s -> s.count("/xacml/pep/authzen-catalogue") > before),
                        "the running worker did not pull on an event");
                assertEquals(baseline + 1, workers(), "exactly one worker thread runs");
                pep.stop();
                assertFalse(pep.status().running);
                assertEquals(baseline, workers(), "a worker outlived stop()");
            } finally {
                pool.shutdownNow();
                pep.close();
            }
        }
    }

    private static long workers() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(thread -> thread.isAlive() && thread.getName().equals("iya-pep " + Stub.NAME))
                .count();
    }

    private static void await(CountDownLatch latch) {
        try {
            latch.await(10, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static PepConfig central(Stub stub, String tag) {
        PepConfig configuration = new PepConfig(Stub.NAME, Mode.CENTRAL, Keys.keyFile(tag), stub.base, Stub.APP);
        configuration.heartbeatIntervalMs = 1000;
        return configuration;
    }

    private static Subject alice() {
        return Subject.user("alice", Map.<String, JsonNode>of());
    }

    private static Access read42() {
        return Access.of("read", "order", "42");
    }
}
