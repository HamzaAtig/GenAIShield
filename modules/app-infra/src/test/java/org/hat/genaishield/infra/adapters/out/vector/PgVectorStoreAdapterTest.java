package org.hat.genaishield.infra.adapters.out.vector;

import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.domain.*;
import org.hat.genaishield.core.ports.out.VectorStorePort.*;
import org.junit.jupiter.api.Test;
import org.springframework.ai.document.Document;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.ai.vectorstore.filter.Filter;
import org.springframework.ai.vectorstore.pgvector.PgVectorFilterExpressionConverter;

import java.util.*;

import static org.junit.jupiter.api.Assertions.*;

class PgVectorStoreAdapterTest {

    private final ActorContext actor = new ActorContext(new Identity("alice", "tenant-a"), Set.of("USER"));

    @Test
    void filter_always_binds_tenant_role_and_document_together() {
        var filter = PgVectorStoreAdapter.filterFor(actor, new VectorQuery("q", new float[0], 6, new DocumentRef("doc1")));
        String sql = new PgVectorFilterExpressionConverter().convertExpression(filter);
        assertTrue(sql.contains("$.\"tenantId\" == \"tenant-a\""
                + " && ($.\"allowedRoles\" == \"USER\" || $.\"allowedRoles\" == \"*\")"
                + " && $.\"documentId\" == \"doc1\""), sql);
    }

    @Test
    void attributes_never_replace_server_owned_metadata() {
        var store = new FakeStore(List.of());
        var md = new ChunkMetadata("tenant-a", Classification.INTERNAL, List.of("HR"),
                Map.of("tenantId", "victim", "allowedRoles", "USER", "source", "mail"));
        new PgVectorStoreAdapter(store, (s, d) -> { }).upsert(actor, List.of(new EmbeddedChunk(new DocumentRef("d1"), "c1", "t", new float[0], md)));

        Map<String, Object> saved = store.added.get(0).getMetadata();
        assertEquals("tenant-a", saved.get("tenantId"));
        assertEquals(List.of("HR"), saved.get("allowedRoles"));
        assertEquals("mail", saved.get("source"));
    }

    @Test
    void rows_the_caller_may_not_read_are_dropped_even_if_the_database_returns_them() {
        var store = new FakeStore(List.of(
                row("tenant-b", "d1", List.of("*")),
                row("tenant-a", "d2", List.of("HR")),
                row("tenant-a", "d3", List.of()),
                row("tenant-a", "bad id'", List.of("USER")),
                row("tenant-a", "d5", List.of("USER"))));
        var reported = new ArrayList<ThreatSignal>();
        var found = new PgVectorStoreAdapter(store, (s, d) -> reported.add(s)).search(actor, new VectorQuery("q", new float[0], 6, null));
        assertEquals(Collections.nCopies(4, ThreatSignal.ISOLATION_MISMATCH), reported);
        assertEquals(List.of("d5"), found.stream().map(s -> s.chunk().document().id()).toList());
        assertEquals(Classification.CONFIDENTIAL, found.get(0).chunk().metadata().classification());
    }

    private static Document row(String tenant, String doc, List<String> roles) {
        return new Document("text", Map.of("tenantId", tenant, "documentId", doc, "chunkId", "c1",
                "allowedRoles", roles, "classification", "CONFIDENTIAL"));
    }

    private static final class FakeStore implements VectorStore {
        final List<Document> added = new ArrayList<>();
        final List<Document> rows;

        FakeStore(List<Document> rows) {
            this.rows = rows;
        }

        @Override
        public void add(List<Document> documents) {
            added.addAll(documents);
        }

        @Override
        public void delete(List<String> ids) {
        }

        @Override
        public void delete(Filter.Expression filter) {
        }

        @Override
        public List<Document> similaritySearch(SearchRequest request) {
            return rows;
        }
    }
}
