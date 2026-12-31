package org.hat.genaishield.infra.adapters.out.vector;

import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Classification;
import org.hat.genaishield.core.domain.DocumentRef;
import org.hat.genaishield.core.domain.SafeIdentifier;
import org.hat.genaishield.core.policy.RoleClearance;
import org.hat.genaishield.core.ports.out.ThreatSignalPort;
import org.hat.genaishield.core.ports.out.VectorStorePort;
import org.springframework.ai.document.Document;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.ai.vectorstore.filter.Filter;
import org.springframework.ai.vectorstore.filter.FilterExpressionBuilder;

import java.util.*;

public final class PgVectorStoreAdapter implements VectorStorePort {

    /**
     * Stored when a document is open to the whole tenant. A row without any role stays invisible.
     * SafeIdentifier refuses "*", so no caller can send it as a role.
     */
    static final String ANY_ROLE = "*";

    /**
     * Runs a store operation with the tenant made known to the database, so that the database can
     * enforce the tenant boundary itself (row-level security), under the filter built here.
     */
    public interface TenantScope {
        <T> T run(String tenantId, java.util.function.Supplier<T> work);
    }

    /** No database-side scope: the application filter is the only boundary. */
    static final TenantScope UNSCOPED = new TenantScope() {
        @Override
        public <T> T run(String tenantId, java.util.function.Supplier<T> work) {
            return work.get();
        }
    };

    private final VectorStore vectorStore;
    private final ThreatSignalPort threats;
    private final TenantScope scope;

    public PgVectorStoreAdapter(VectorStore vectorStore, ThreatSignalPort threats) {
        this(vectorStore, threats, UNSCOPED);
    }

    public PgVectorStoreAdapter(VectorStore vectorStore, ThreatSignalPort threats, TenantScope scope) {
        this.vectorStore = vectorStore;
        this.threats = threats;
        this.scope = scope == null ? UNSCOPED : scope;
    }

    @Override
    public void upsert(ActorContext actor, List<EmbeddedChunk> chunks) {
        List<Document> docs = new ArrayList<>();
        for (EmbeddedChunk c : chunks) {
            Map<String, Object> md = new HashMap<>();
            c.metadata().attributes().forEach((k, v) -> {
                if (!ChunkMetadata.isReserved(k)) md.put(k, v);
            });
            // Server-owned keys come last, so nothing can overwrite them.
            List<String> roles = c.metadata().allowedRoles();
            md.put("tenantId", actor.identity().tenantId());
            md.put("documentId", c.document().id());
            md.put("chunkId", c.chunkId());
            md.put("allowedRoles", roles.isEmpty() ? List.of(ANY_ROLE) : roles);
            md.put("classification", c.metadata().classification().name());

            // content = chunk text ; metadata = filters + citations
            docs.add(new Document(c.text(), md));
        }
        scope.run(SafeIdentifier.require(actor.identity().tenantId(), "tenantId"), () -> {
            vectorStore.add(docs);
            return null;
        });
    }

    @Override
    public List<ScoredChunk> search(ActorContext actor, VectorQuery query) {
        // Filter BEFORE ranking (tenant and role boundary)
        SearchRequest req = SearchRequest.builder()
                .query(query.queryText())
                .topK(query.topK())
                .filterExpression(filterFor(actor, query))
                .build();

        List<Document> rows = scope.run(SafeIdentifier.require(actor.identity().tenantId(), "tenantId"),
                () -> vectorStore.similaritySearch(req));
        return rows.stream()
                // Second check on what the database really returned
                .filter(d -> {
                    if (isVisible(actor, d.getMetadata())) return true;
                    threats.report(ThreatSignal.ISOLATION_MISMATCH, "row=" + d.getId());
                    return false;
                })
                .map(d -> toScoredChunk(actor, d))
                .toList();
    }

    /** Built as an expression tree, never as text. */
    static Filter.Expression filterFor(ActorContext actor, VectorQuery query) {
        FilterExpressionBuilder b = new FilterExpressionBuilder();
        List<Object> roles = new ArrayList<>(actor.roles());
        roles.add(ANY_ROLE);

        FilterExpressionBuilder.Op op = b.and(
                b.and(
                        b.eq("tenantId", SafeIdentifier.require(actor.identity().tenantId(), "tenantId")),
                        b.in("allowedRoles", roles)),
                b.in("classification", clearedLevels(actor))
        );
        if (query.restrictToDocument().isPresent()) {
            op = b.and(op, b.eq("documentId", query.restrictToDocument().get().id()));
        }
        return op.build();
    }

    /** The classification levels this caller's roles are cleared to read, as stored names. */
    private static List<Object> clearedLevels(ActorContext actor) {
        Classification max = RoleClearance.maxClearance(actor.roles());
        List<Object> levels = new ArrayList<>();
        for (Classification c : Classification.values()) {
            if (c.ordinal() <= max.ordinal()) levels.add(c.name());
        }
        return levels;
    }

    static boolean isVisible(ActorContext actor, Map<String, Object> md) {
        if (!actor.identity().tenantId().equals(md.get("tenantId"))) return false;
        if (!(md.get("documentId") instanceof String id) || !SafeIdentifier.isSafe(id)) return false;
        List<String> roles = rolesOf(md);
        boolean inAudience = roles.contains(ANY_ROLE) || roles.stream().anyMatch(actor::hasRole);
        // Classification is an access control too: an unreadable level falls back to RESTRICTED,
        // so a row the caller is not cleared for stays invisible even if it slips past the filter.
        return inAudience && RoleClearance.clears(actor.roles(), classificationOf(md));
    }

    private static ScoredChunk toScoredChunk(ActorContext actor, Document d) {
        Map<String, Object> md = d.getMetadata();
        EmbeddedChunk chunk = new EmbeddedChunk(
                new DocumentRef(String.valueOf(md.get("documentId"))),
                String.valueOf(md.getOrDefault("chunkId", "unknown")),
                d.getText(),
                new float[0],
                new ChunkMetadata(actor.identity().tenantId(), classificationOf(md), rolesOf(md), Map.of())
        );
        return new ScoredChunk(chunk, extractScore(d));
    }

    private static List<String> rolesOf(Map<String, Object> md) {
        return md.get("allowedRoles") instanceof Collection<?> c
                ? c.stream().map(String::valueOf).toList()
                : List.of();
    }

    private static Classification classificationOf(Map<String, Object> md) {
        try {
            return Classification.valueOf(String.valueOf(md.get("classification")));
        } catch (IllegalArgumentException e) {
            return Classification.RESTRICTED;
        }
    }

    /**
     * How close the chunk is to the question: 1 is the same direction, 0 is unrelated. The store
     * also gives a distance, which runs the other way (0 is the closest): it is never returned as
     * a score.
     */
    static double extractScore(Document d) {
        if (d.getScore() != null) return d.getScore();
        Object v = d.getMetadata().get("score");
        if (v instanceof Number n) return n.doubleValue();
        v = d.getMetadata().get("distance");
        if (v instanceof Number n) return 1d - n.doubleValue();
        return 0d;
    }

}
