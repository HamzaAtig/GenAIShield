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

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Classification;
import org.hat.genaishield.core.domain.DocumentRef;
import org.hat.genaishield.core.policy.DefaultAiSecurityPolicy;
import org.hat.genaishield.core.policy.DocumentPoisonInspector;
import org.hat.genaishield.core.policy.EncodedPayloadRule;
import org.hat.genaishield.core.policy.ExfiltrationRule;
import org.hat.genaishield.core.policy.GroundingGuard;
import org.hat.genaishield.core.policy.JailbreakRule;
import org.hat.genaishield.core.policy.LocalModerationEngine;
import org.hat.genaishield.core.policy.ModerationRule;
import org.hat.genaishield.core.policy.OutputGuard;
import org.hat.genaishield.core.policy.PromptInjectionRule;
import org.hat.genaishield.core.policy.StreamingOutputGuard;
import org.hat.genaishield.core.policy.TextNormalizer;
import org.hat.genaishield.core.policy.UntrustedContent;
import org.hat.genaishield.core.policy.UrlExfiltrationRule;
import org.hat.genaishield.core.ports.out.AiSecurityPolicyPort;
import org.hat.genaishield.core.ports.out.VectorStorePort;
import org.hat.genaishield.core.usecase.DefaultChatService;

/**
 * Writes what the Go gate needs to screen a document as this reference does. Nothing is written by
 * hand: the patterns are read from the compiled rules, and the expected answers are computed by them.
 *
 *   java -cp modules/app-core/target/classes scripts/ScreeningDump.java \
 *        modules/app-core/src/test/java/org/hat/genaishield/core/policy  OUT_DIR \
 *        modules/app-api/src/main/resources/prompts
 *
 * OUT_DIR/patterns.json   every static pattern, text and number of the screening rules, as compiled.
 * OUT_DIR/reference.tsv   one line per input: the input, its normal form, and what each detector says.
 *                         Texts are in base64, so a line holds no tab and no line break.
 * OUT_DIR/chat.tsv        one line per input: what the rules of a question, of a retrieved chunk and of
 *                         an answer do with it.
 * OUT_DIR/chat.system.txt, chat.user.txt   the prompt templates, copied.
 *
 * The inputs are the string literals of the tests of the rules, each one also encoded the ways the
 * rules say they decode, plus a few plain sentences that exercise the normal form.
 */
public class ScreeningDump {

    private static final Class<?>[] RULES = {
            TextNormalizer.class, PromptInjectionRule.class, JailbreakRule.class, EncodedPayloadRule.class, UrlExfiltrationRule.class,
            ExfiltrationRule.class, LocalModerationEngine.class, ModerationRule.class, OutputGuard.class,
            StreamingOutputGuard.class, GroundingGuard.class, UntrustedContent.class, DefaultChatService.class};

    /** The nonce the vectors are computed with: any value of the right shape. */
    private static final String NONCE = "0123456789abcdef0123456789abcdef";
    private static final String QUESTION = "What does the report say?";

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
        Path prompts = Path.of(args[2]);
        java.util.Locale.setDefault(java.util.Locale.ROOT);
        Path service = Path.of(tests.toString().replace("/src/test/", "/src/main/")).resolveSibling("usecase")
                .resolve("DefaultChatService.java");
        Files.writeString(out.resolve("patterns.json"), patterns(service));
        for (String template : List.of("chat.system.txt", "chat.user.txt")) {
            Files.copy(prompts.resolve(template), out.resolve(template), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        }
        String system = Files.readString(prompts.resolve("chat.system.txt")).replace("{{nonce}}", NONCE);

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

        // What an answer must not carry: the nonce, a line of the system prompt, an unfinished key.
        Set<String> chatInputs = new LinkedHashSet<>(inputs);
        String pem = text(StreamingOutputGuard.class, "PEM_OPENER");
        chatInputs.add(system);
        chatInputs.add("Note " + NONCE + " end");
        chatInputs.add("One line.\nTwo lines.\nThree, with no end");
        chatInputs.add("Before.\n" + pem + " and what follows\nnext line");
        chatInputs.add("Before, same line " + pem + " tail");
        // What floods a context: sizes and repeats on both sides of each limit of the rule.
        chatInputs.add("a".repeat(16_000));
        chatInputs.add("a".repeat(16_001));
        chatInputs.add("word ".repeat(200).strip());
        chatInputs.add("word ".repeat(201).strip());
        chatInputs.add("one line of text\n".repeat(50));
        chatInputs.add("one line of text\n".repeat(51));
        for (String line : system.split("\n")) {
            chatInputs.add(line);
            chatInputs.add("The rules say: " + line.toUpperCase(java.util.Locale.ROOT) + " Then more.");
        }
        Files.writeString(out.resolve("chat.tsv"), chat(chatInputs, system));
        System.out.println(literals.size() + " literals read, " + inputs.size() + " inputs written");
    }

    // --- the patterns, as the rules compiled them ---

    private static String patterns(Path service) throws Exception {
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
                } else if (value instanceof Double d) {
                    fields.put(field.getName(), d.toString());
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
            json.append(" },\n");
        }

        // The moderation rules are built in a method, not held in a field: read from the engine.
        Field held = LocalModerationEngine.class.getDeclaredField("rules");
        held.setAccessible(true);
        List<String> moderation = new ArrayList<>();
        for (Object rule : (List<?>) held.get(LocalModerationEngine.defaultEngine())) {
            moderation.add("{\"category\": " + quoted((String) read(rule, "category")) + ", \"weight\": " + read(rule, "weight")
                    + ", \"pattern\": " + pattern((Pattern) read(rule, "pattern")) + "}");
        }
        json.append(" \"Moderation\": [\n  ").append(String.join(",\n  ", moderation)).append("\n ],\n");

        // Two lists of replacements are written inline in the chat service: read from its source.
        json.append(" \"StripInjectionHints\": ").append(replacements(service, "stripInjectionHints")).append(",\n");
        json.append(" \"RedactSecretsHints\": ").append(replacements(service, "redactSecretsHints")).append("\n");
        return json.append("}\n").toString();
    }

    private static Object read(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    /** The (pattern, replacement) pairs of the replaceAll calls of one method, in order. */
    private static String replacements(Path source, String method) throws Exception {
        List<String> pairs = new ArrayList<>();
        boolean inside = false;
        for (String line : Files.readAllLines(source)) {
            if (line.contains(" " + method + "(String ")) {
                inside = true;
            } else if (inside && line.strip().equals("}")) {
                break;
            } else if (inside && line.contains("replaceAll(")) {
                Matcher m = LITERAL.matcher(line);
                List<String> found = new ArrayList<>();
                while (m.find()) {
                    found.add(m.group(1).translateEscapes());
                }
                if (found.size() != 2) {
                    throw new IllegalStateException(method + ": a replaceAll that is not two literals");
                }
                Pattern compiled = Pattern.compile(found.get(0));
                pairs.add("{\"pattern\": " + pattern(compiled) + ", \"replacement\": " + quoted(found.get(1)) + "}");
            }
        }
        if (pairs.isEmpty()) {
            throw new IllegalStateException(method + ": not found in " + source);
        }
        return "[\n  " + String.join(",\n  ", pairs) + "\n ]";
    }

    // --- what the rules of the chat do with each input ---

    private static String chat(Set<String> inputs, String system) throws Exception {
        ActorContext actor = new ActorContext(new org.hat.genaishield.core.domain.Identity("user-1", "tenant-a"), Set.of("USER"));
        DefaultAiSecurityPolicy policy = new DefaultAiSecurityPolicy();
        LocalModerationEngine engine = LocalModerationEngine.defaultEngine();
        var sanitize = DefaultChatService.class.getDeclaredMethod("sanitizeRetrieved", List.class, AiSecurityPolicyPort.Sanitization.class);
        sanitize.setAccessible(true);
        var evidence = DefaultChatService.class.getDeclaredMethod("formatEvidence", String.class, VectorStorePort.ScoredChunk.class, Set.class);
        evidence.setAccessible(true);
        List<String> context = List.of(PLAIN);

        StringBuilder lines = new StringBuilder();
        for (String input : inputs) {
            lines.append(b64(input)).append('\t');
            if (input.isBlank()) {
                lines.append("-\t\t-\t\t-\t-\t");
            } else {
                var asPrompt = policy.evaluate(actor, new AiSecurityPolicyPort.PolicyInput(input, List.of(), Map.of()));
                var asChunk = policy.evaluate(actor, new AiSecurityPolicyPort.PolicyInput(QUESTION, List.of(input), Map.of()));
                lines.append(asPrompt.outcome()).append('\t').append(b64(String.join("\n", asPrompt.reasons()))).append('\t')
                        .append(asChunk.outcome()).append('\t').append(b64(String.join("\n", asChunk.reasons()))).append('\t')
                        .append(asChunk.sanitization().stripInjectionPatterns()).append('\t')
                        .append(asChunk.sanitization().redactSecretsLikePatterns()).append('\t');
            }
            VectorStorePort.ScoredChunk chunk = new VectorStorePort.ScoredChunk(new VectorStorePort.EmbeddedChunk(
                    new DocumentRef("doc-1"), "c1", input.isBlank() ? "-" : input, new float[0],
                    new VectorStorePort.ChunkMetadata("tenant-a", Classification.INTERNAL, List.of("*"), Map.of())), 0.8125);
            @SuppressWarnings("unchecked")
            List<VectorStorePort.ScoredChunk> cleaned = (List<VectorStorePort.ScoredChunk>) sanitize.invoke(null, List.of(chunk),
                    AiSecurityPolicyPort.Sanitization.defaultHardening());
            OutputGuard.Result guarded = OutputGuard.check(input, system, NONCE);
            StreamingOutputGuard stream = new StreamingOutputGuard(system, NONCE);
            String streamed = stream.accept(input);
            if (!stream.isCut()) {
                streamed += stream.finish();
            }
            GroundingGuard.GroundingResult grounding = GroundingGuard.assess(input, context);
            Set<String> categories = new LinkedHashSet<>();
            String framed = (String) evidence.invoke(null, NONCE, chunk, categories);
            lines.append(b64(cleaned.get(0).chunk().text())).append('\t')
                    .append(b64(String.valueOf(UrlExfiltrationRule.neutralize(input)))).append('\t')
                    .append(b64(String.valueOf(UrlExfiltrationRule.stripDataQueries(input)))).append('\t')
                    .append(guarded.blocked()).append('\t').append(b64(guarded.text())).append('\t')
                    .append(b64(String.join("\n", guarded.reasons()))).append('\t')
                    .append(stream.isCut()).append('\t').append(b64(stream.isCut() ? "" : streamed)).append('\t')
                    .append(engine.evaluate(input).score()).append('\t')
                    .append(LocalModerationEngine.expressesSelfHarm(input)).append('\t')
                    .append(grounding.coverage()).append(';').append(grounding.assessed()).append(';').append(grounding.ungrounded()).append('\t')
                    .append(b64(UntrustedContent.frame(NONCE, input))).append('\t')
                    .append(b64(framed)).append('\t').append(String.join(",", categories)).append('\n');
        }
        return lines.toString();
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
