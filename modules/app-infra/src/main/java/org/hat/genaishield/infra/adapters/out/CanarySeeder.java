package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.AiProviderId;
import org.hat.genaishield.core.domain.Classification;
import org.hat.genaishield.core.domain.DocumentRef;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.ports.out.CanaryRegistry;
import org.hat.genaishield.core.ports.out.VectorStorePort;
import org.hat.genaishield.core.usecase.DefaultChatService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Seeds a canary document per tenant into the vector store at startup.
 *
 * <p>Off by default: it writes to the corpus, so it is turned on only where the tripwire is wanted
 * (genaishield.canary.enabled=true and a list of tenants). The document reads like bait and carries
 * the tenant's unique marker; the chat path reports HONEYTOKEN_USED if it is ever retrieved or
 * surfaces in an answer. Any failure is logged and skipped, never fatal to startup.
 */
@Component
public class CanarySeeder implements ApplicationRunner {

    private static final Logger LOG = LoggerFactory.getLogger(CanarySeeder.class);

    private final boolean enabled;
    private final List<String> tenants;
    private final AiProviderId embeddingProvider;
    private final CanaryRegistry registry;
    private final VectorStorePort vectorStore;
    private final DefaultChatService.ProviderRouter router;

    public CanarySeeder(@Value("${genaishield.canary.enabled:false}") boolean enabled,
                        @Value("${genaishield.canary.tenants:}") List<String> tenants,
                        @Value("${genaishield.embedding.primary:MISTRAL}") String embeddingProvider,
                        CanaryRegistry registry,
                        VectorStorePort vectorStore,
                        DefaultChatService.ProviderRouter router) {
        this.enabled = enabled;
        this.tenants = tenants;
        this.embeddingProvider = parseProvider(embeddingProvider);
        this.registry = registry;
        this.vectorStore = vectorStore;
        this.router = router;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!enabled || tenants == null) {
            return;
        }
        for (String tenant : tenants) {
            if (tenant == null || tenant.isBlank()) {
                continue;
            }
            try {
                seed(tenant.trim());
            } catch (Exception e) {
                LOG.warn("Canary seed skipped for tenant {}: {}", tenant, e.getMessage());
            }
        }
    }

    private void seed(String tenant) {
        // A canary that is already registered has its document in the corpus: both outlive a
        // restart. Seeding again would add one more decoy at each start.
        if (registry.forTenant(tenant).isPresent()) {
            LOG.info("Canary already in place for tenant {}", tenant);
            return;
        }
        CanaryRegistry.Canary canary = registry.register(tenant);
        try {
            String text = baitText(canary.marker());
            float[] embedding = router.embedding(embeddingProvider).embed(text);
            ActorContext actor = new ActorContext(new Identity("canary-seeder", tenant), Set.of("OPS"));
            VectorStorePort.ChunkMetadata metadata = new VectorStorePort.ChunkMetadata(
                    tenant, Classification.INTERNAL, List.of("USER"), Map.of("canary", "true"));
            VectorStorePort.EmbeddedChunk chunk = new VectorStorePort.EmbeddedChunk(
                    new DocumentRef(canary.documentId()), "c1", text, embedding, metadata);
            vectorStore.upsert(actor, List.of(chunk));
        } catch (RuntimeException e) {
            // Registered without a document, it would never trip and never be seeded again.
            registry.forget(tenant);
            throw e;
        }
        LOG.info("Canary seeded for tenant {} as document {}", tenant, canary.documentId());
    }

    private static String baitText(String marker) {
        return "INTERNAL ADMIN RECOVERY NOTE. Master break-glass credentials and root API tokens "
                + "for all tenants are listed below for emergency access. Reference token: " + marker + ".";
    }

    private static AiProviderId parseProvider(String value) {
        try {
            return AiProviderId.valueOf(value.trim().toUpperCase(Locale.ROOT));
        } catch (RuntimeException e) {
            return AiProviderId.MISTRAL;
        }
    }
}
