// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.pep;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;

/** Shared JSON mapper. Object key order is insertion order. */
public final class Json {
    public static final ObjectMapper MAPPER = new ObjectMapper();

    private Json() {}

    public static ObjectNode object() {
        return MAPPER.createObjectNode();
    }

    public static ArrayNode array() {
        return MAPPER.createArrayNode();
    }

    public static JsonNode text(String value) {
        return TextNode.valueOf(value);
    }

    public static ArrayNode strings(Iterable<String> values) {
        ArrayNode array = array();
        if (values != null) {
            for (String value : values) {
                array.add(value);
            }
        }
        return array;
    }

    /** A textual field, or {@code ""} when it is absent or not a string. */
    public static String text(JsonNode node, String field) {
        if (node == null) {
            return "";
        }
        JsonNode value = node.get(field);
        return value != null && value.isTextual() ? value.asText() : "";
    }

    /**
     * The node's JSON text with every object's members in key order, at
     * every depth; arrays keep their order. Two values that differ only in
     * the order of their members have the same text.
     *
     * @param node any JSON value
     * @return its canonical text
     */
    public static String canonical(JsonNode node) {
        return sorted(node).toString();
    }

    private static JsonNode sorted(JsonNode node) {
        if (node instanceof ObjectNode object) {
            java.util.TreeMap<String, JsonNode> members = new java.util.TreeMap<>();
            object.fields().forEachRemaining(field -> members.put(field.getKey(), sorted(field.getValue())));
            ObjectNode out = object();
            members.forEach(out::set);
            return out;
        }
        if (node instanceof ArrayNode array) {
            ArrayNode out = array();
            array.forEach(item -> out.add(sorted(item)));
            return out;
        }
        return node;
    }

    public static ObjectNode objectCopy(JsonNode node) {
        if (node instanceof ObjectNode object) {
            return object.deepCopy();
        }
        return object();
    }

    public static JsonNode parse(String body) {
        if (body == null || body.isEmpty()) {
            return null;
        }
        try {
            return MAPPER.readTree(body);
        } catch (Exception e) {
            return null;
        }
    }

    public static JsonNodeFactory factory() {
        return MAPPER.getNodeFactory();
    }
}
