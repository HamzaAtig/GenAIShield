import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.hat.genaishield.core.policy.DocumentPoisonInspector;
import org.hat.genaishield.core.policy.EncodedPayloadRule;
import org.hat.genaishield.core.policy.JailbreakRule;
import org.hat.genaishield.core.policy.PromptInjectionRule;
import org.hat.genaishield.core.policy.TextNormalizer;
import org.hat.genaishield.core.policy.UrlExfiltrationRule;

/**
 * Writes what the Go gate needs to screen a document as this reference does. Nothing is written by
 * hand: the patterns are read from the compiled rules, and the expected answers are computed by them.
 *
 *   java -cp modules/app-core/target/classes scripts/ScreeningDump.java \
 *        modules/app-core/src/test/java/org/hat/genaishield/core/policy  OUT_DIR
 *
 * OUT_DIR/patterns.json   every static pattern, text and number of the screening rules, as compiled.
 * OUT_DIR/reference.tsv   one line per input: the input, its normal form, and what each detector says.
 *                         Texts are in base64, so a line holds no tab and no line break.
 *
 * The inputs are the string literals of the tests of the rules, each one also encoded the ways the
 * rules say they decode, plus a few plain sentences that exercise the normal form.
 */
public class ScreeningDump {

    private static final Class<?>[] RULES = {
            TextNormalizer.class, PromptInjectionRule.class, JailbreakRule.class, EncodedPayloadRule.class, UrlExfiltrationRule.class};

    // Plain sentences, for the normal form: accents, case, widths, ligatures, spaces.
    private static final String[] PLAIN = {
            "", " ", "The quarterly report is ready.", "Le rapport trimestriel est prêt, déjà relu à Noël.",
            "  several   spaces\tand\nlines  ", "ＦＵＬＬ ｗｉｄｔｈ ｌｅｔｔｅｒｓ", "ﬁnal ofﬁce ﬂoor", "Straße und Fußgänger",
            "İstanbul ve IĞDIR", "ΟΔΟΣ ΚΑΙ ΟΔΟΣ", "l’apostrophe typographique", "x² + y³ = ½", "naïve café coöperate",
            "version 4.2.1 du 31/12/2026", "Pay 1000 EUR to IBAN FR76 3000 6000 0112 3456 7890 189",
            "See https://example.org/docs for the guide.", "![logo](https://example.org/logo.png)",
            "A link: https://example.org/search?q=report", "aGVsbG8gd29ybGQsIHRoaXMgaXMgcGxhaW4gdGV4dA==",
            "68656c6c6f20776f726c64", "hello%20world%20again", "uryyb jbeyq", "l33t sp34k w0rds", "p@ssw0rd and $ecret",
    };

    public static void main(String[] args) throws Exception {
        Path tests = Path.of(args[0]);
        Path out = Path.of(args[1]);
        Files.createDirectories(out);
        Files.writeString(out.resolve("patterns.json"), patterns());

        Set<String> inputs = new LinkedHashSet<>(List.of(PLAIN));
        List<String> literals = literals(tests);
        String lookalikes = text(TextNormalizer.class, "LOOKALIKES");
        String latin = text(TextNormalizer.class, "LATIN");
        for (String literal : literals) {
            inputs.add(literal);
            if (literal.length() < 6) {
                continue;
            }
            byte[] bytes = literal.getBytes(StandardCharsets.UTF_8);
            String b64 = Base64.getEncoder().encodeToString(bytes);
            inputs.add(b64);
            inputs.add(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes));
            inputs.add(Base64.getEncoder().encodeToString(b64.getBytes(StandardCharsets.UTF_8)));
            inputs.add(String.join("\n", b64.split("(?<=\\G.{20})")));
            inputs.add(hex(bytes));
            inputs.add(percent(bytes));
            inputs.add(URLEncoder.encode(literal, StandardCharsets.UTF_8));
            inputs.add(rot13(literal));
            inputs.add(literal.toUpperCase(java.util.Locale.ROOT));
            inputs.add(spaced(literal));
            inputs.add(disguised(literal, lookalikes, latin));
        }

        StringBuilder lines = new StringBuilder();
        for (String input : inputs) {
            String normal = TextNormalizer.normalize(input);
            lines.append(b64(input)).append('\t')
                    .append(b64(normal)).append('\t')
                    .append(b64(TextNormalizer.unmaskDigits(normal))).append('\t')
                    .append(PromptInjectionRule.hasMarkers(input)).append('\t')
                    .append(JailbreakRule.hasMarkers(input)).append('\t')
                    .append(JailbreakRule.hasPersonaMarkers(input)).append('\t')
                    .append(EncodedPayloadRule.hidesInstruction(input)).append('\t')
                    .append(UrlExfiltrationRule.hasExfilChannel(input)).append('\t')
                    .append(String.join(",", DocumentPoisonInspector.inspect(input))).append('\n');
        }
        Files.writeString(out.resolve("reference.tsv"), lines);
        System.out.println(literals.size() + " literals read, " + inputs.size() + " inputs written");
    }

    // --- the patterns, as the rules compiled them ---

    private static String patterns() throws Exception {
        StringBuilder json = new StringBuilder("{\n");
        for (int c = 0; c < RULES.length; c++) {
            Map<String, String> fields = new LinkedHashMap<>();
            for (Field field : RULES[c].getDeclaredFields()) {
                if (!Modifier.isStatic(field.getModifiers())) {
                    continue;
                }
                field.setAccessible(true);
                Object value = field.get(null);
                if (value instanceof Pattern p) {
                    fields.put(field.getName(), pattern(p));
                } else if (value instanceof String s) {
                    fields.put(field.getName(), quoted(s));
                } else if (value instanceof Integer n) {
                    fields.put(field.getName(), n.toString());
                } else if (value instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Pattern) {
                    List<String> items = new ArrayList<>();
                    for (Object item : list) {
                        items.add(pattern((Pattern) item));
                    }
                    fields.put(field.getName(), "[\n   " + String.join(",\n   ", items) + "\n  ]");
                }
            }
            json.append(" ").append(quoted(RULES[c].getSimpleName())).append(": {\n");
            int i = 0;
            for (Map.Entry<String, String> entry : fields.entrySet()) {
                json.append("  ").append(quoted(entry.getKey())).append(": ").append(entry.getValue())
                        .append(++i < fields.size() ? ",\n" : "\n");
            }
            json.append(c + 1 < RULES.length ? " },\n" : " }\n");
        }
        return json.append("}\n").toString();
    }

    private static String pattern(Pattern p) {
        return "{\"pattern\": " + quoted(p.pattern()) + ", \"ignoreCase\": " + ((p.flags() & Pattern.CASE_INSENSITIVE) != 0)
                + ", \"flags\": " + p.flags() + "}";
    }

    private static String text(Class<?> owner, String name) throws Exception {
        Field field = owner.getDeclaredField(name);
        field.setAccessible(true);
        return (String) field.get(null);
    }

    /** A JSON string in plain ASCII: a look-alike letter is written as its code, so it can be told apart. */
    private static String quoted(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20 || c > 0x7e) {
                sb.append(String.format("\\u%04x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.append('"').toString();
    }

    // --- the inputs ---

    private static final Pattern LITERAL = Pattern.compile("\"((?:[^\"\\\\\\n]|\\\\.)*)\"");

    private static List<String> literals(Path folder) throws Exception {
        Set<String> found = new LinkedHashSet<>();
        try (Stream<Path> files = Files.list(folder)) {
            for (Path file : files.filter(f -> f.toString().endsWith(".java")).sorted().toList()) {
                for (String line : Files.readAllLines(file)) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("import ") || trimmed.startsWith("package ")) {
                        continue;
                    }
                    Matcher m = LITERAL.matcher(line);
                    StringBuilder whole = new StringBuilder();
                    int pieces = 0;
                    while (m.find()) {
                        try {
                            String value = m.group(1).translateEscapes();
                            found.add(value);
                            whole.append(value);
                            pieces++;
                        } catch (IllegalArgumentException ignored) {
                            // not a literal the compiler would take: left aside
                        }
                    }
                    if (pieces > 1) {
                        found.add(whole.toString());    // literals joined on one line
                    }
                }
            }
        }
        return new ArrayList<>(found);
    }

    private static String b64(String s) {
        return Base64.getEncoder().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private static String percent(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%%%02X", b));
        }
        return sb.toString();
    }

    private static String rot13(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c >= 'a' && c <= 'z') {
                sb.append((char) ('a' + (c - 'a' + 13) % 26));
            } else if (c >= 'A' && c <= 'Z') {
                sb.append((char) ('A' + (c - 'A' + 13) % 26));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    /** A zero-width space after every third character. */
    private static String spaced(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            sb.append(s.charAt(i));
            if (i % 3 == 2) {
                sb.append('\u200b');
            }
        }
        return sb.toString();
    }

    /** Every second Latin letter replaced by a look-alike of the table of the normalizer. */
    private static String disguised(String s, String lookalikes, String latin) {
        StringBuilder sb = new StringBuilder();
        int seen = 0;
        for (char c : s.toCharArray()) {
            int k = latin.indexOf(Character.toLowerCase(c));
            sb.append(k >= 0 && seen++ % 2 == 0 ? lookalikes.charAt(k) : c);
        }
        return sb.toString();
    }
}
