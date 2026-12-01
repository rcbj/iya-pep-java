// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep.local;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.iyasec.pep.Decision;
import com.iyasec.pep.Json;
import com.iyasec.pep.Obligation;
import com.iyasec.pep.PepException;
import com.iyasec.pep.authzen.Authzen;
import com.iyasec.pep.authzen.Catalogue;
import com.iyasec.pep.authzen.Outcome;
import com.iyasec.pep.authzen.Refusal;
import com.iyasec.pep.authzen.Trusted;
import com.iyasec.pep.credential.Audience;
import com.iyasec.pep.credential.Credential;
import com.iyasec.pep.engine.AttributeValue;
import com.iyasec.pep.engine.CompileException;
import com.iyasec.pep.engine.Designator;
import com.iyasec.pep.engine.Names;
import com.iyasec.pep.engine.Policies;
import com.iyasec.pep.engine.PolicyDocument;
import com.iyasec.pep.engine.Request;
import com.iyasec.pep.engine.Resolver;
import com.iyasec.pep.engine.Response;
import com.iyasec.pep.http.Answer;
import com.iyasec.pep.http.Body;
import com.iyasec.pep.http.Field;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * {@code local} mode: the bound application's policies, pulled and compiled,
 * and the decision made in process.
 */
public final class Local {
    private static final String PIP_NS = "urn:sts:xacml:pip:1.0";
    private static final String XACML_NS = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
    private static final String SUBJECT_ID = "urn:oasis:names:tc:xacml:1.0:subject:subject-id";
    private static final String SUBJECT_KIND = "urn:sts:xacml:subject-kind";
    /** The service refuses more designators than this in one PIP query. */
    public static final int MAX_DESIGNATORS = 50;

    private Local() {}

    /** What a {@code local} PEP holds. */
    public static final class Held {
        public final Policies policies;
        public final Catalogue catalogue;
        public final String policyToken;
        public final String catalogueToken;
        public final List<Designator> subjectDesignators;
        /**
         * The highest repository revision installed or told on a {@code 304},
         * or null while the service has sent none (an older service).
         */
        public final Long revision;
        /** The revision of each document held, by its repository name; a document the service sent none for is absent. */
        public final Map<String, Long> documentRevisions;
        /**
         * The run of consecutive answers that went back to a lower revision
         * and agreed with each other, or null when the last answer did not
         * go back. Part of what is held, so it is counted and acted on in
         * the same compare-and-install step as the set itself.
         */
        public final Regression regression;

        public Held(Policies policies, Catalogue catalogue, String policyToken, String catalogueToken,
                    List<Designator> subjectDesignators) {
            this(policies, catalogue, policyToken, catalogueToken, subjectDesignators, null, Map.of());
        }

        public Held(Policies policies, Catalogue catalogue, String policyToken, String catalogueToken,
                    List<Designator> subjectDesignators, Long revision, Map<String, Long> documentRevisions) {
            this(policies, catalogue, policyToken, catalogueToken, subjectDesignators, revision, documentRevisions,
                    null);
        }

        public Held(Policies policies, Catalogue catalogue, String policyToken, String catalogueToken,
                    List<Designator> subjectDesignators, Long revision, Map<String, Long> documentRevisions,
                    Regression regression) {
            this.policies = policies;
            this.catalogue = catalogue;
            this.policyToken = policyToken;
            this.catalogueToken = catalogueToken;
            this.subjectDesignators = subjectDesignators;
            this.revision = revision;
            this.documentRevisions = Map.copyOf(documentRevisions);
            this.regression = regression;
        }

    }

    /**
     * Consecutive answers that went back: the lower top-level revision they
     * carried (null when only a document went back and the answer had none),
     * the sync token they carried, and how many agreed in a row.
     */
    public static final class Regression {
        public final Long revision;
        public final String token;
        public final int count;

        Regression(Long revision, String token, int count) {
            this.revision = revision;
            this.token = token;
            this.count = count;
        }

        boolean agrees(Long otherRevision, String otherToken) {
            return Objects.equals(revision, otherRevision) && Objects.equals(token, otherToken);
        }
    }

    /**
     * How many answers in a row must agree on the same lower revision and the
     * same sync token before the PEP believes the service really went back (a
     * restore from backup, or a memory store restarted) and adopts it. Two
     * pulls racing, or a node a moment behind, give at most one stale answer
     * between newer ones, and any answer that does not agree starts the count
     * again; three agreeing answers in a row are the service itself.
     */
    public static final int REGRESSION_AGREEMENTS = 3;

    /**
     * What one pull did. {@code held} is null when nothing held changes: both
     * answers {@code 304} with no higher revision, a set refused as older with
     * an unchanged catalogue, or a deferral.
     */
    public static final class Pull {
        public final boolean changed;
        public final Held held;
        /**
         * The service answered {@code 503 temporarily_unavailable}: a revision
         * is still being assigned. Nothing was installed, and this is not a failure.
         */
        public final boolean deferred;
        /** With {@code deferred}: the {@code Retry-After}, in milliseconds, or null when there was none to read. */
        public final Long retryAfterMs;
        /** Why the pulled policy set was not installed (older than the one held), or null. */
        public final String refused;
        /**
         * Why the answer went back to a lower revision and was not taken (a
         * set refused, or a {@code 304} whose {@code Policy-Revision} is
         * lower), set only on the FIRST answer of an agreeing run, so it is
         * reported once per state change rather than on every poll; or null.
         */
        public final String regressionStarted;
        /**
         * What was adopted after {@link #REGRESSION_AGREEMENTS} agreeing
         * answers said the service went back, or null.
         */
        public final String adopted;

        public Pull(boolean changed, Held held) {
            this(changed, held, false, null, null, null, null);
        }

        Pull(boolean changed, Held held, boolean deferred, Long retryAfterMs, String refused) {
            this(changed, held, deferred, retryAfterMs, refused, null, null);
        }

        Pull(boolean changed, Held held, boolean deferred, Long retryAfterMs, String refused,
             String regressionStarted, String adopted) {
            this.changed = changed;
            this.held = held;
            this.deferred = deferred;
            this.retryAfterMs = retryAfterMs;
            this.refused = refused;
            this.regressionStarted = regressionStarted;
            this.adopted = adopted;
        }
    }

    /** What one local decision was, for the record. {@code outcome} is null when the evaluation was refused. */
    public static final class Made {
        public final Decision decision;
        public final Outcome outcome;

        public Made(Decision decision, Outcome outcome) {
            this.decision = decision;
            this.outcome = outcome;
        }
    }

    /**
     * Pulls the policies and the catalogue, and compiles. {@code held} is what
     * is held now, whose tokens are sent and whose parts are kept on {@code 304}.
     *
     * <p>Revisions (iya-sts #2352): a set whose top-level {@code revision} is
     * lower than the one held, or that would take any document back to a
     * lower revision, is not installed; the held set is kept and the
     * catalogue is still taken. An equal revision under another sync token
     * IS installed: the service moves the token without a new revision for a
     * change that decides nothing (a description, an orphan mark), and
     * refusing it would leave the PEP on a token that is never current. A
     * {@code Policy-Revision} on a {@code 304} raises the held revision and
     * never lowers it. A service that sends no revision is followed by its
     * sync token alone, as before.
     *
     * <p>The revision going DOWN (rcbj/iya-sts #2385): a restore from backup
     * rolls the service's counter back with its policies, and a memory store
     * numbers from 1 again after a restart. Two escapes, so that neither
     * leaves the PEP on the old policies (or "not current") until it restarts:
     * <ul>
     * <li>A FULL pull, one sent with no sync token (the first pull), is
     * authoritative: it installs what the service sends, whatever its
     * revision, and the service's revisions replace the ones held.</li>
     * <li>After {@link #REGRESSION_AGREEMENTS} answers in a row that go back
     * to the SAME lower revision under the SAME sync token, that revision
     * becomes the floor: the set is installed and its document revisions
     * replace the ones held, or, for a {@code 304}, the held revision is
     * lowered to the header's. Any other answer starts the count again.</li>
     * </ul>
     */
    public static Pull pull(Credential credential, String base, String name, Held held) throws PepException {
        String policiesUrl = base + "/xacml/pep/policies?scope=bound-application&pep=" + form(name);
        String catalogueUrl = base + "/xacml/pep/authzen-catalogue";
        String sentToken = held == null ? null : held.policyToken;
        // Sent with no sync token: the service answers with everything it
        // holds, and that answer is authoritative.
        boolean full = sentToken == null || sentToken.isEmpty();
        Answer policiesAnswer = credential.call(Audience.PEP, "GET", policiesUrl, "application/json",
                etag(sentToken), null);
        Long heldRevision = held == null ? null : held.revision;
        Regression heldRegression = held == null ? null : held.regression;
        List<PolicyDocument> policyRows = null;
        String policyToken = null;
        Long setRevision = null;
        Map<String, Long> rowRevisions = new HashMap<>();
        String refused = null;
        // What this answer says about going back: null when it did not, else
        // the run it extends or starts.
        Regression regression = null;
        String regressionStarted = null;
        String adopted = null;
        // Whether the held revision and document revisions are REPLACED by
        // this answer's (a full pull, or a lower floor adopted) rather than
        // only ever raised.
        boolean replace = full;
        if (policiesAnswer.status == 503 && "temporarily_unavailable".equals(errorOf(policiesAnswer))) {
            // A change is still being numbered on another node. Not a failure:
            // keep what is held and ask again soon.
            return new Pull(false, null, true, retryAfterMs(policiesAnswer.retryAfter), null);
        } else if (policiesAnswer.status == 304 && held != null) {
            setRevision = revisionOf(policiesAnswer.policyRevision);
            if (heldRevision != null && setRevision != null && setRevision < heldRevision) {
                // The same set, at a lower revision: what a restore that
                // changed no policy looks like. Lowered only once it agrees.
                regression = extend(heldRegression, setRevision, held.policyToken);
                String why = "the service answered 304 at revision " + setRevision + ", lower than revision "
                        + heldRevision + " held";
                if (regression.count >= REGRESSION_AGREEMENTS) {
                    adopted = why + "; " + regression.count + " answers in a row agree, so revision "
                            + setRevision + " is the new floor";
                    regression = null;
                    replace = true;
                } else {
                    if (regression.count == 1) {
                        regressionStarted = why;
                    }
                    setRevision = null;
                }
            }
        } else if (policiesAnswer.status == 200) {
            JsonNode json = policiesAnswer.json();
            if (json == null) {
                throw new PepException("policy", "the policy pull is not JSON");
            }
            policyToken = json.path("syncToken").isTextual() ? json.get("syncToken").asText() : unquote(policiesAnswer.etag);
            policyRows = rows(json);
            setRevision = revisionOf(json.get("revision"));
            if (setRevision == null) {
                setRevision = revisionOf(policiesAnswer.policyRevision);
            }
            for (JsonNode row : json.get("policies")) {
                Long revision = revisionOf(row.get("revision"));
                if (revision != null) {
                    rowRevisions.put(documentKey(row), revision);
                }
            }
            if (held != null && !full) {
                if (heldRevision != null && setRevision != null && setRevision < heldRevision) {
                    refused = "the pulled set is at revision " + setRevision + ", older than revision "
                            + heldRevision + " held";
                } else {
                    // Run whenever the answer carries document revisions,
                    // with or without a top-level one.
                    for (Map.Entry<String, Long> row : rowRevisions.entrySet()) {
                        Long kept = held.documentRevisions.get(row.getKey());
                        if (kept != null && row.getValue() < kept) {
                            refused = "the pulled set has policy " + row.getKey() + " at revision "
                                    + row.getValue() + ", older than revision " + kept + " held";
                            break;
                        }
                    }
                }
                if (refused != null) {
                    regression = extend(heldRegression, setRevision, policyToken);
                    if (regression.count >= REGRESSION_AGREEMENTS) {
                        adopted = refused + "; " + regression.count + " answers in a row agree, so the set is"
                                + " installed and revision " + setRevision + " is the new floor";
                        refused = null;
                        regression = null;
                        replace = true;
                    } else {
                        if (regression.count == 1) {
                            regressionStarted = refused;
                        }
                        policyRows = null;
                        setRevision = null;
                    }
                }
            }
        } else {
            throw refusal("the policy pull", policiesAnswer);
        }

        Answer catalogueAnswer = credential.call(Audience.PEP, "GET", catalogueUrl, "application/json",
                etag(held == null ? null : held.catalogueToken), null);
        Catalogue catalogue = null;
        String catalogueToken = null;
        if (catalogueAnswer.status == 304 && held != null) {
            catalogue = null;
        } else if (catalogueAnswer.status == 200) {
            JsonNode json = catalogueAnswer.json();
            if (json == null) {
                throw new PepException("policy", "the catalogue pull is not JSON");
            }
            catalogueToken = json.path("syncToken").isTextual() ? json.get("syncToken").asText() : unquote(catalogueAnswer.etag);
            try {
                catalogue = Catalogue.fromPull(json);
            } catch (Refusal r) {
                throw new PepException("policy", "the catalogue was refused: " + r.code + " " + r.message);
            }
        } else {
            throw refusal("the catalogue pull", catalogueAnswer);
        }

        // The held revision only ever rises (the higher of what is held and
        // what this answer carried: a 304's header, or an installed set's),
        // except when this answer replaces it: a full pull, or a floor
        // adopted after agreeing answers.
        Long keptRevision = heldRevision;
        if (replace && setRevision != null) {
            keptRevision = setRevision;
        } else if (setRevision != null && (keptRevision == null || setRevision > keptRevision)) {
            keptRevision = setRevision;
        }
        boolean revisionMoved = !Objects.equals(keptRevision, heldRevision);
        boolean regressionMoved = held != null && !sameRun(heldRegression, regression);
        Map<String, Long> heldDocuments = held == null ? Map.of() : held.documentRevisions;
        if (policyRows == null && replace && keptRevision != null) {
            // A 304 floor: the set is unchanged, but no document can be at a
            // revision above the repository's, so a copy held above the new
            // floor is forgotten rather than allowed to refuse the service's
            // next set.
            Map<String, Long> lowered = new HashMap<>();
            for (Map.Entry<String, Long> entry : heldDocuments.entrySet()) {
                if (entry.getValue() <= keptRevision) {
                    lowered.put(entry.getKey(), entry.getValue());
                }
            }
            heldDocuments = lowered;
        }
        if (policyRows == null && catalogue == null) {
            if (revisionMoved || regressionMoved) {
                return new Pull(false, new Held(held.policies, held.catalogue, held.policyToken, held.catalogueToken,
                        held.subjectDesignators, keptRevision, heldDocuments, regression), false, null, refused,
                        regressionStarted, adopted);
            }
            return new Pull(false, null, false, null, refused, regressionStarted, adopted);
        }
        Policies compiled;
        String keptPolicyToken;
        Map<String, Long> keptDocuments;
        if (policyRows != null) {
            try {
                compiled = Policies.compile(policyRows);
            } catch (CompileException e) {
                throw new PepException("policy", "the pulled set does not compile: " + e.getMessage());
            }
            keptPolicyToken = policyToken;
            keptDocuments = rowRevisions;
        } else {
            compiled = held.policies;
            keptPolicyToken = held.policyToken;
            keptDocuments = heldDocuments;
        }
        Catalogue keptCatalogue;
        String keptCatalogueToken;
        if (catalogue != null) {
            keptCatalogue = catalogue;
            keptCatalogueToken = catalogueToken;
        } else {
            keptCatalogue = held.catalogue;
            keptCatalogueToken = held.catalogueToken;
        }
        return new Pull(true, new Held(compiled, keptCatalogue, keptPolicyToken, keptCatalogueToken,
                compiled.designators(Names.ACCESS_SUBJECT), keptRevision, keptDocuments, regression), false, null,
                refused, regressionStarted, adopted);
    }

    /** The run of going-back answers this one extends, if it agrees with the last, or starts. */
    private static Regression extend(Regression run, Long revision, String token) {
        if (run != null && run.agrees(revision, token)) {
            return new Regression(revision, token, run.count + 1);
        }
        return new Regression(revision, token, 1);
    }

    private static boolean sameRun(Regression a, Regression b) {
        if (a == null || b == null) {
            return a == b;
        }
        return a.agrees(b.revision, b.token) && a.count == b.count;
    }

    /** Decides one evaluation body in process. */
    public static Made decide(Credential credential, String base, Held held, JsonNode body, Trusted trusted,
                              String subjectId, boolean applicationSubject, Instant now) {
        com.iyasec.pep.authzen.Mapped mapped;
        try {
            mapped = Authzen.mapEvaluation(body, held.catalogue, trusted);
        } catch (Refusal refusal) {
            return new Made(Decision.deny("the evaluation was refused (" + refusal.code + "): " + refusal.message), null);
        }
        PipAnswers pip = resolveSubject(credential, base, held, mapped.request, subjectId, applicationSubject);
        Response response = held.policies.evaluate(mapped.request, now, pip);
        Outcome outcome = Authzen.outcome(response, mapped.supportedObligations, held.catalogue.obligationsProfile);
        Decision decision;
        if (outcome.fault) {
            decision = Decision.unavailable(outcome.why);
        } else if (outcome.decision) {
            List<Obligation> obligations = new ArrayList<>();
            for (com.iyasec.pep.authzen.Handed handed : outcome.handed) {
                Obligation obligation = com.iyasec.pep.Bodies.obligationFrom(handed.obligation);
                if (obligation != null) {
                    obligations.add(obligation);
                }
            }
            List<Obligation> advice = new ArrayList<>();
            if (response.advice != null) {
                for (com.iyasec.pep.engine.Obligation item : response.advice) {
                    advice.add(adviceOf(item));
                }
            }
            decision = Decision.permit(obligations, advice);
        } else {
            decision = Decision.deny(outcome.why);
        }
        return new Made(decision, outcome);
    }

    /** The PIP query: the subject, and what to resolve for it. */
    public static String pipQuery(String subjectId, boolean applicationSubject, List<Designator> designators) {
        StringBuilder out = new StringBuilder();
        out.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        out.append("<PIPRequest xmlns=\"").append(PIP_NS).append("\">\n");
        out.append("  <Request xmlns=\"").append(XACML_NS).append("\" CombinedDecision=\"false\" ReturnPolicyIdList=\"false\">\n");
        out.append("    <Attributes Category=\"").append(Names.ACCESS_SUBJECT).append("\">\n");
        out.append("      <Attribute AttributeId=\"").append(SUBJECT_ID).append("\" IncludeInResult=\"true\">\n");
        out.append("        <AttributeValue DataType=\"").append(Names.STRING).append("\">")
                .append(escape(subjectId)).append("</AttributeValue>\n");
        out.append("      </Attribute>\n");
        if (applicationSubject) {
            out.append("      <Attribute AttributeId=\"").append(SUBJECT_KIND).append("\" IncludeInResult=\"false\">\n");
            out.append("        <AttributeValue DataType=\"").append(Names.STRING).append("\">application</AttributeValue>\n");
            out.append("      </Attribute>\n");
        }
        out.append("    </Attributes>\n  </Request>\n");
        if (designators != null) {
            for (Designator designator : designators) {
                out.append("  <AttributeDesignator xmlns=\"").append(XACML_NS).append("\" Category=\"")
                        .append(escape(designator.category)).append("\" AttributeId=\"")
                        .append(escape(designator.attributeId)).append("\" DataType=\"")
                        .append(escape(designator.dataType)).append("\" MustBePresent=\"false\"/>\n");
            }
        }
        out.append("</PIPRequest>\n");
        return out.toString();
    }

    /** Reads a {@code PIPResponse}. An answer that cannot be read is no answers. */
    public static PipAnswers readPipAnswer(String text) {
        PipAnswers out = new PipAnswers();
        Document document;
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setNamespaceAware(true);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            DocumentBuilder builder = factory.newDocumentBuilder();
            document = builder.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return out;
        }
        Element root = document.getDocumentElement();
        if (root == null || !"PIPResponse".equals(localName(root))) {
            return out;
        }
        for (Element attributes : descendants(root, "Attributes")) {
            String category = attributes.getAttribute("Category");
            for (Element attribute : children(attributes, "Attribute")) {
                String id = attribute.getAttribute("AttributeId");
                for (Element value : children(attribute, "AttributeValue")) {
                    String dataType = value.hasAttribute("DataType") ? value.getAttribute("DataType") : Names.STRING;
                    String lexical = value.getTextContent() == null ? "" : value.getTextContent().trim();
                    out.answers.computeIfAbsent(key(category, id, dataType), k -> new ArrayList<>())
                            .add(new AttributeValue(dataType, lexical));
                }
            }
        }
        return out;
    }

    /** What the PIP answered, by category, attribute id and datatype. */
    public static final class PipAnswers implements Resolver {
        private final Map<String, List<AttributeValue>> answers = new HashMap<>();

        @Override
        public List<AttributeValue> resolve(Designator designator) {
            List<AttributeValue> found = answers.get(key(designator.category, designator.attributeId, designator.dataType));
            return found == null ? null : List.copyOf(found);
        }
    }

    private static PipAnswers resolveSubject(Credential credential, String base, Held held, Request request,
                                             String subjectId, boolean applicationSubject) {
        List<String> carried = new ArrayList<>();
        for (com.iyasec.pep.engine.Category category : request.categories) {
            if (!Names.ACCESS_SUBJECT.equals(category.category)) {
                continue;
            }
            for (com.iyasec.pep.engine.Attribute attribute : category.attributes) {
                carried.add(category.category + "\n" + attribute.attributeId);
            }
        }
        List<Designator> wanted = new ArrayList<>();
        for (Designator designator : held.subjectDesignators) {
            if (wanted.size() >= MAX_DESIGNATORS) {
                break;
            }
            if (!carried.contains(designator.category + "\n" + designator.attributeId)) {
                wanted.add(designator);
            }
        }
        if (wanted.isEmpty() || subjectId == null || subjectId.isEmpty()) {
            return new PipAnswers();
        }
        String url = base + "/xacml/pip";
        String query = pipQuery(subjectId, applicationSubject, wanted);
        try {
            Answer answer = credential.call(Audience.PEP, "POST", url, "application/xml", List.of(), Body.xml(query));
            if (answer.status == 200) {
                return readPipAnswer(answer.body);
            }
        } catch (PepException ignored) {
            return new PipAnswers();
        }
        return new PipAnswers();
    }

    private static Obligation adviceOf(com.iyasec.pep.engine.Obligation advice) {
        ObjectNode properties = Json.object();
        if (advice.assignments != null) {
            for (com.iyasec.pep.engine.Assignment assignment : advice.assignments) {
                JsonNode existing = properties.get(assignment.attributeId);
                if (existing == null) {
                    properties.put(assignment.attributeId, assignment.value);
                } else if (existing.isArray()) {
                    ((ArrayNode) existing).add(assignment.value);
                } else {
                    ArrayNode values = Json.array();
                    values.add(existing.deepCopy());
                    values.add(assignment.value);
                    properties.set(assignment.attributeId, values);
                }
            }
        }
        String id = advice.id == null ? "" : advice.id;
        return new Obligation(id, id, properties);
    }

    private static List<PolicyDocument> rows(JsonNode json) throws PepException {
        JsonNode list = json.get("policies");
        if (list == null || !list.isArray()) {
            throw new PepException("policy", "the policy pull has no policies array");
        }
        List<PolicyDocument> rows = new ArrayList<>();
        for (JsonNode row : list) {
            rows.add(new PolicyDocument(
                    text(row, "policyId"),
                    text(row, "kind"),
                    text(row, "version"),
                    row.path("isRoot").isBoolean() && row.get("isRoot").booleanValue(),
                    text(row, "document")));
        }
        int roots = 0;
        for (PolicyDocument row : rows) {
            if (row.isRoot) {
                roots++;
            }
        }
        if (roots != 1) {
            String note = text(json, "rootNote");
            String message = ("the pulled set has no single root policy " + note).stripTrailing();
            throw new PepException("policy", message);
        }
        return rows;
    }

    private static String errorOf(Answer answer) {
        JsonNode json = answer.json();
        return json != null && json.path("error").isTextual() ? json.get("error").asText() : "";
    }

    /** A revision: a non-negative JSON integer, or null when there is none to read. */
    private static Long revisionOf(JsonNode value) {
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong() || value.longValue() < 0) {
            return null;
        }
        return value.longValue();
    }

    /** A {@code Policy-Revision} header: decimal digits only, or null. */
    private static Long revisionOf(String header) {
        String text = header == null ? "" : header.trim();
        if (text.isEmpty() || text.length() > 18) {
            return null;
        }
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) < '0' || text.charAt(i) > '9') {
                return null;
            }
        }
        return Long.parseLong(text);
    }

    /** {@code Retry-After} in milliseconds: delay-seconds or an HTTP-date; null when it is neither. */
    private static Long retryAfterMs(String header) {
        String text = header == null ? "" : header.trim();
        if (text.isEmpty()) {
            return null;
        }
        Long seconds = revisionOf(text);
        if (seconds != null) {
            return seconds > Long.MAX_VALUE / 1000 ? Long.MAX_VALUE : seconds * 1000;
        }
        try {
            Instant at = java.time.ZonedDateTime.parse(text, java.time.format.DateTimeFormatter.RFC_1123_DATE_TIME)
                    .toInstant();
            return Math.max(0, at.toEpochMilli() - System.currentTimeMillis());
        } catch (java.time.format.DateTimeParseException e) {
            return null;
        }
    }

    /** A policy row's repository name, which its revision belongs to; its policyId if it has none. */
    private static String documentKey(JsonNode row) {
        String name = text(row, "name");
        return name.isEmpty() ? text(row, "policyId") : name;
    }

    private static PepException refusal(String what, Answer answer) {
        JsonNode json = answer.json();
        String error = "";
        String description = "";
        if (json != null) {
            if (json.path("error").isTextual()) {
                error = json.get("error").asText();
            }
            if (json.path("error_description").isTextual()) {
                description = json.get("error_description").asText();
            }
        }
        return new PepException("refused", (what + " answered " + answer.status + " " + error + " " + description).stripTrailing());
    }

    private static List<Field> etag(String token) {
        if (token == null || token.isEmpty()) {
            return List.of();
        }
        return List.of(new Field("If-None-Match", "\"" + token + "\""));
    }

    private static String unquote(String etag) {
        if (etag == null) {
            return "";
        }
        String text = etag.trim();
        if (text.startsWith("W/")) {
            text = text.substring(2).trim();
        }
        int start = 0;
        int end = text.length();
        while (start < end && text.charAt(start) == '"') {
            start++;
        }
        while (end > start && text.charAt(end - 1) == '"') {
            end--;
        }
        return text.substring(start, end);
    }

    private static String text(JsonNode node, String field) {
        JsonNode value = node == null ? null : node.get(field);
        return value != null && value.isTextual() ? value.asText() : "";
    }

    private static String form(String name) {
        return java.net.URLEncoder.encode(name == null ? "" : name, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String escape(String text) {
        if (text == null) {
            return "";
        }
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static String key(String category, String attributeId, String dataType) {
        return category + "\n" + attributeId + "\n" + dataType;
    }

    private static String localName(Node node) {
        String local = node.getLocalName();
        return local == null || local.isEmpty() ? node.getNodeName() : local;
    }

    private static List<Element> descendants(Element root, String name) {
        List<Element> found = new ArrayList<>();
        collect(root, name, found);
        return found;
    }

    private static void collect(Node node, String name, List<Element> found) {
        Node child = node.getFirstChild();
        while (child != null) {
            if (child instanceof Element element) {
                if (name.equals(localName(element))) {
                    found.add(element);
                }
                collect(element, name, found);
            }
            child = child.getNextSibling();
        }
    }

    private static List<Element> children(Element parent, String name) {
        List<Element> found = new ArrayList<>();
        Node child = parent.getFirstChild();
        while (child != null) {
            if (child instanceof Element element && name.equals(localName(element))) {
                found.add(element);
            }
            child = child.getNextSibling();
        }
        return found;
    }
}
