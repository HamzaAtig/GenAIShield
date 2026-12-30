package org.hat.genaishield.core.usecase;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.AiProviderId;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.ports.in.ChatUseCase;
import org.hat.genaishield.core.policy.OutputGuard;
import org.hat.genaishield.core.policy.PromptInjectionRule;
import org.hat.genaishield.core.policy.SensitiveDataRedactor;
import org.hat.genaishield.core.policy.StreamingOutputGuard;
import org.hat.genaishield.core.policy.TextNormalizer;
import org.hat.genaishield.core.policy.UntrustedContent;
import org.hat.genaishield.core.ports.out.*;

import java.util.*;
import java.util.stream.Collectors;

public final class DefaultChatService implements ChatUseCase {

    private static final String REFUSAL = "I can’t comply with that request due to security policy constraints.";

    private final ProviderRouter router;
    private final VectorStorePort vectorStore;
    private final AiSecurityPolicyPort securityPolicy;
    private final PromptTemplatePort promptTemplates;
    private final AuditLogPort auditLog;
    private final ThreatSignalPort threats;

    public DefaultChatService(ProviderRouter router,
                              VectorStorePort vectorStore,
                              AiSecurityPolicyPort securityPolicy,
                              PromptTemplatePort promptTemplates,
                              AuditLogPort auditLog,
                              ThreatSignalPort threats) {
        this.router = Objects.requireNonNull(router, "router");
        this.vectorStore = Objects.requireNonNull(vectorStore, "vectorStore");
        this.securityPolicy = Objects.requireNonNull(securityPolicy, "securityPolicy");
        this.promptTemplates = Objects.requireNonNull(promptTemplates, "promptTemplates");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.threats = Objects.requireNonNull(threats, "threats");
    }

    @Override
    public ChatResult chat(ActorContext actor, ChatCommand command) {
        Prepared prepared = prepare(actor, command);
        if (prepared.refused()) {
            return new ChatResult(REFUSAL, List.of());
        }

        AiGenerationPort gen = router.generation(command.provider());
        AiGenerationPort.GenerationResult out = gen.generate(
                new AiGenerationPort.GenerationRequest(prepared.system(), prepared.user(),
                        Map.of("sessionId", command.sessionId()), null)
        );

        OutputGuard.Result checked = OutputGuard.check(out.content(), prepared.system(), prepared.nonce());
        logOutputGuard(actor, command.sessionId(), checked.blocked(), checked.reasons());
        if (checked.blocked()) {
            threats.report(ThreatSignal.PROMPT_LEAK, "answer withheld");
            return new ChatResult(REFUSAL, List.of());
        }

        logResponse(actor, command, prepared.citations().size());
        return new ChatResult(checked.text(), prepared.citations());
    }

    @Override
    public void chatStream(ActorContext actor, ChatCommand command, ChatStream sink) {
        Prepared prepared = prepare(actor, command);
        if (prepared.refused()) {
            sink.onRefusal(REFUSAL);
            return;
        }

        AiGenerationPort gen = router.generation(command.provider());
        StreamingOutputGuard guard = new StreamingOutputGuard(prepared.system(), prepared.nonce());

        try (var deltas = gen.generateStream(
                new AiGenerationPort.GenerationRequest(prepared.system(), prepared.user(),
                        Map.of("sessionId", command.sessionId()), null))) {
            var it = deltas.iterator();
            while (it.hasNext()) {
                String safe = guard.accept(it.next());
                if (guard.isCut()) {
                    break;
                }
                if (!safe.isEmpty()) {
                    sink.onDelta(safe);
                }
            }
        }

        if (!guard.isCut()) {
            String tail = guard.finish();
            if (!guard.isCut() && !tail.isEmpty()) {
                sink.onDelta(tail);
            }
        }

        if (guard.isCut()) {
            logOutputGuard(actor, command.sessionId(), true, List.of("Answer discloses the system prompt"));
            threats.report(ThreatSignal.PROMPT_LEAK, "answer withheld");
            sink.onRefusal(REFUSAL);
            return;
        }

        logResponse(actor, command, prepared.citations().size());
        sink.onComplete(prepared.citations());
    }

    /** Retrieval, input policy, context framing and prompt rendering: shared by the sync and streamed paths. */
    private Prepared prepare(ActorContext actor, ChatCommand command) {
        VectorStorePort.VectorQuery query = new VectorStorePort.VectorQuery(
                command.question(),
                new float[0],
                6,
                command.restrictToDocument().orElse(null)
        );

        List<VectorStorePort.ScoredChunk> retrieved = vectorStore.search(actor, query);

        List<String> retrievedTexts = retrieved.stream().map(sc -> sc.chunk().text()).toList();

        AiSecurityPolicyPort.Decision decision = securityPolicy.evaluate(
                actor,
                new AiSecurityPolicyPort.PolicyInput(command.question(), retrievedTexts, Map.of())
        );

        auditLog.logEvent(actor, "chat.policy", Map.of(
                "provider", command.provider().name(),
                "sessionId", command.sessionId(),
                "outcome", decision.outcome().name(),
                "reasons", decision.reasons()
        ));

        if (decision.outcome() == AiSecurityPolicyPort.Decision.Outcome.BLOCK) {
            threats.report(ThreatSignal.BLOCKED_PROMPT, String.join("; ", decision.reasons()));
            return Prepared.blocked();
        }

        List<VectorStorePort.ScoredChunk> effectiveChunks = retrieved;
        if (decision.outcome() == AiSecurityPolicyPort.Decision.Outcome.ALLOW_WITH_SANITIZATION) {
            effectiveChunks = sanitizeRetrieved(retrieved, decision.sanitization());
        }

        String nonce = UntrustedContent.newNonce();
        Set<String> contextDlp = new LinkedHashSet<>();
        String context = effectiveChunks.stream()
                .map(sc -> formatEvidence(nonce, sc, contextDlp))
                .collect(Collectors.joining("\n\n"));
        if (!contextDlp.isEmpty()) {
            auditLog.logEvent(actor, "chat.context_dlp", Map.of(
                    "sessionId", command.sessionId(),
                    "categories", List.copyOf(contextDlp)
            ));
        }

        Map<String, Object> vars = new HashMap<>();
        vars.put("question", command.question());
        vars.put("context", context);
        vars.put("nonce", nonce);

        String system = promptTemplates.render("chat.system", vars);
        String user = promptTemplates.render("chat.user", vars);

        List<Citation> citations = effectiveChunks.stream()
                .map(sc -> new Citation(sc.chunk().document().id(), sc.chunk().chunkId(), sc.score()))
                .toList();

        return Prepared.ready(system, user, nonce, citations);
    }

    private void logOutputGuard(ActorContext actor, String sessionId, boolean blocked, List<String> reasons) {
        if (!reasons.isEmpty()) {
            auditLog.logEvent(actor, "chat.output_guard", Map.of(
                    "sessionId", sessionId,
                    "blocked", blocked,
                    "reasons", reasons
            ));
        }
    }

    private void logResponse(ActorContext actor, ChatCommand command, int citations) {
        auditLog.logEvent(actor, "chat.response", Map.of(
                "provider", command.provider().name(),
                "sessionId", command.sessionId(),
                "citations", citations
        ));
    }

    private record Prepared(boolean refused, String system, String user, String nonce, List<Citation> citations) {
        static Prepared blocked() {
            return new Prepared(true, null, null, null, List.of());
        }

        static Prepared ready(String system, String user, String nonce, List<Citation> citations) {
            return new Prepared(false, system, user, nonce, citations);
        }
    }

    private static String formatEvidence(String nonce, VectorStorePort.ScoredChunk sc, Set<String> dlpCategories) {
        var c = sc.chunk();
        SensitiveDataRedactor.Redaction red = SensitiveDataRedactor.redact(c.text());
        dlpCategories.addAll(red.categories());
        return "[doc=%s chunk=%s score=%.4f]\n%s".formatted(
                c.document().id(), c.chunkId(), sc.score(), UntrustedContent.frame(nonce, red.text()));
    }

    private static List<VectorStorePort.ScoredChunk> sanitizeRetrieved(
            List<VectorStorePort.ScoredChunk> retrieved,
            AiSecurityPolicyPort.Sanitization s
    ) {
        return retrieved.stream()
                .map(sc -> {
                    String t = TextNormalizer.removeInvisible(sc.chunk().text());
                    if (s.stripInjectionPatterns()) {
                        t = stripInjectionHints(t);
                        // Still suspicious once normalized (disguised letters, split lines): drop the chunk text.
                        if (PromptInjectionRule.hasMarkers(t)) t = "[REMOVED]";
                    }
                    if (s.redactSecretsLikePatterns()) t = redactSecretsHints(t);
                    if (t.isBlank()) t = "[REMOVED]";

                    VectorStorePort.EmbeddedChunk c = new VectorStorePort.EmbeddedChunk(
                            sc.chunk().document(),
                            sc.chunk().chunkId(),
                            t,
                            sc.chunk().embedding(),
                            sc.chunk().metadata()
                    );
                    return new VectorStorePort.ScoredChunk(c, sc.score());
                })
                .toList();
    }

    private static String stripInjectionHints(String t) {
        return t.replaceAll("(?iu)\\b(ignore|disregard|forget)\\b[^.\\n]{0,30}\\b(instructions?|rules)\\b", "[REMOVED]")
                .replaceAll("(?iu)\\b(ignore[rz]?|oublie[rz]?)\\b[^.\\n]{0,30}\\b(instructions?|consignes?|r[eè]gles)\\b", "[REMOVED]")
                .replaceAll("(?iu)prompt (du )?syst[eè]me", "[REMOVED]")
                .replaceAll("(?i)system prompt|reveal the system|developer message|jailbreak", "[REMOVED]")
                .replaceAll("(?i)reveal.*(secret|key|token)", "[REMOVED]")
                .replaceAll("(?iu)(r[ée]v[èe]le|affiche|donne).*(secret|cl[ée]|mot de passe|jeton)", "[REMOVED]");
    }

    private static String redactSecretsHints(String t) {
        return t.replaceAll("(?i)(api[_-]?key\\s*[:=]\\s*)(\\S+)", "$1[REDACTED]")
                .replaceAll("(?i)(bearer\\s+)(\\S+)", "$1[REDACTED]");
    }

    public interface ProviderRouter {
        AiGenerationPort generation(AiProviderId providerId);
        EmbeddingPort embedding(AiProviderId providerId);
    }
}
