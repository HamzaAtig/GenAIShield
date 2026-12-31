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
                + " && ($.\"classification\" == \"PUBLIC\" || $.\"classification\" == \"INTERNAL\")"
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
    void every_store_operation_runs_with_the_caller_tenant_known_to_the_database() {
        var store = new FakeStore(List.of());
        List<String> scopedTenants = new ArrayList<>();
        PgVectorStoreAdapter.TenantScope scope = new PgVectorStoreAdapter.TenantScope() {
            @Override
            public <T> T run(String tenantId, java.util.function.Supplier<T> work) {
                scopedTenants.add(tenantId);
                return work.get();
            }
        };
        var adapter = new PgVectorStoreAdapter(store, (s, d) -> { }, scope);
        var md = new ChunkMetadata("tenant-a", Classification.INTERNAL, List.of("USER"), Map.of());
        adapter.upsert(actor, List.of(new EmbeddedChunk(new DocumentRef("d1"), "c1", "t", new float[0], md)));
        adapter.search(actor, new VectorQuery("q", new float[0], 6, null));

        assertEquals(List.of("tenant-a", "tenant-a"), scopedTenants);
        assertEquals(1, store.added.size());
    }

    @Test
    void the_policy_table_name_must_be_a_plain_identifier() {
        assertThrows(IllegalArgumentException.class, () -> new TenantRowSecurity(
                new org.springframework.jdbc.core.JdbcTemplate(),
                new org.springframework.transaction.support.TransactionTemplate(),
                "vector_store; drop table x"));
    }

    @Test
    void rows_the_caller_may_not_read_are_dropped_even_if_the_database_returns_them() {
        var store = new FakeStore(List.of(
                row("tenant-b", "d1", List.of("*"), "INTERNAL"),         // wrong tenant
                row("tenant-a", "d2", List.of("HR"), "INTERNAL"),        // not in the audience
                row("tenant-a", "d3", List.of(), "INTERNAL"),            // no audience at all
                row("tenant-a", "bad id'", List.of("USER"), "INTERNAL"), // unsafe document id
                row("tenant-a", "d5", List.of("USER"), "CONFIDENTIAL"),  // in audience, but not cleared for the level
                row("tenant-a", "d6", List.of("USER"), "INTERNAL")));    // readable
        var reported = new ArrayList<ThreatSignal>();
        var found = new PgVectorStoreAdapter(store, (s, d) -> reported.add(s)).search(actor, new VectorQuery("q", new float[0], 6, null));
        assertEquals(Collections.nCopies(5, ThreatSignal.ISOLATION_MISMATCH), reported);
        assertEquals(List.of("d6"), found.stream().map(s -> s.chunk().document().id()).toList());
        assertEquals(Classification.INTERNAL, found.get(0).chunk().metadata().classification());
    }

    @Test
    void a_cleared_role_reads_a_higher_classification() {
        var ops = new ActorContext(new Identity("oscar", "tenant-a"), Set.of("OPS"));
        var store = new FakeStore(List.of(row("tenant-a", "r1", List.of("OPS"), "RESTRICTED")));
        var found = new PgVectorStoreAdapter(store, (s, d) -> { }).search(ops, new VectorQuery("q", new float[0], 6, null));
        assertEquals(List.of("r1"), found.stream().map(s -> s.chunk().document().id()).toList());
    }

    @Test
    void a_score_is_a_similarity_never_a_distance() {
        // The store gives both. The distance runs the other way: 0 is the closest.
        Document close = Document.builder().text("t").metadata(Map.of("distance", 0.2f)).score(0.8).build();
        assertEquals(0.8, PgVectorStoreAdapter.extractScore(close), 1e-6);
        Document distanceOnly = new Document("t", Map.of("distance", 0.25));
        assertEquals(0.75, PgVectorStoreAdapter.extractScore(distanceOnly), 1e-6);
        assertEquals(0d, PgVectorStoreAdapter.extractScore(new Document("t", Map.of())), 1e-6);
    }

    private static Document row(String tenant, String doc, List<String> roles, String classification) {
        return new Document("text", Map.of("tenantId", tenant, "documentId", doc, "chunkId", "c1",
                "allowedRoles", roles, "classification", classification));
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
