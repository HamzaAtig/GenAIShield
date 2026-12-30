package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.AiProviderId;
import org.hat.genaishield.core.ports.out.AiGenerationPort;
import org.hat.genaishield.core.ports.out.CanaryRegistry;
import org.hat.genaishield.core.ports.out.EmbeddingPort;
import org.hat.genaishield.core.ports.out.VectorStorePort;
import org.hat.genaishield.core.usecase.DefaultChatService;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** One decoy per tenant, whatever the number of starts. */
class CanarySeederTest {

    private final List<VectorStorePort.EmbeddedChunk> written = new ArrayList<>();
    private boolean storeDown;

    private final VectorStorePort store = new VectorStorePort() {
        @Override
        public void upsert(ActorContext actor, List<EmbeddedChunk> chunks) {
            if (storeDown) throw new IllegalStateException("connection refused");
            written.addAll(chunks);
        }

        @Override
        public List<ScoredChunk> search(ActorContext actor, VectorQuery query) {
            return List.of();
        }
    };

    private CanarySeeder seeder(CanaryRegistry registry) {
        EmbeddingPort embedding = new EmbeddingPort() {
            @Override
            public AiProviderId providerId() {
                return AiProviderId.MISTRAL;
            }

            @Override
            public float[] embed(String text) {
                return new float[]{0.1f, 0.2f, 0.3f};
            }
        };
        DefaultChatService.ProviderRouter router = new DefaultChatService.ProviderRouter() {
            @Override
            public AiGenerationPort generation(AiProviderId providerId) {
                throw new UnsupportedOperationException();
            }

            @Override
            public EmbeddingPort embedding(AiProviderId providerId) {
                return embedding;
            }
        };
        return new CanarySeeder(true, List.of("tenant-a", "tenant-b"), "MISTRAL", registry, store, router);
    }

    @Test
    void a_restart_does_not_add_a_second_decoy() {
        // The registry outlives the restart, as it does in the database.
        CanaryRegistry registry = new InMemoryCanaryRegistry();
        seeder(registry).run(null);
        assertEquals(2, written.size());
        String marker = registry.forTenant("tenant-a").orElseThrow().marker();

        seeder(registry).run(null);
        assertEquals(2, written.size(), "The decoys of the first start are still the only ones.");
        assertEquals(marker, registry.forTenant("tenant-a").orElseThrow().marker());
    }

    @Test
    void a_decoy_that_could_not_be_written_is_tried_again_at_the_next_start() {
        CanaryRegistry registry = new InMemoryCanaryRegistry();
        storeDown = true;
        seeder(registry).run(null);
        assertTrue(written.isEmpty());
        assertTrue(registry.forTenant("tenant-a").isEmpty(), "A canary with no document would never trip.");

        storeDown = false;
        seeder(registry).run(null);
        assertEquals(2, written.size());
        assertTrue(written.get(0).text().contains(registry.forTenant("tenant-a").orElseThrow().marker()));
    }
}
