package org.hat.genaishield.core.usecase;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.AiProviderId;
import org.hat.genaishield.core.domain.Classification;
import org.hat.genaishield.core.domain.DocumentRef;
import org.hat.genaishield.core.domain.ForgedInputException;
import org.hat.genaishield.core.domain.SafeIdentifier;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.policy.DocumentClassifier;
import org.hat.genaishield.core.policy.DocumentPoisonInspector;
import org.hat.genaishield.core.policy.TextNormalizer;
import org.hat.genaishield.core.ports.in.IngestDocumentUseCase;
import org.hat.genaishield.core.ports.out.*;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class DefaultIngestService implements IngestDocumentUseCase {

    public interface EmbeddingRouter {
        EmbeddingPort embedding(AiProviderId providerId);
    }

    private final EmbeddingRouter router;
    private final TextSplitterPort splitter;
    private final VectorStorePort vectorStore;
    private final AntivirusScannerPort antivirus;
    private final AuditLogPort auditLog;
    private final TextAnonymizerPort anonymizer;
    private final ThreatSignalPort threats;
    private final long maxBytes;
    private final Set<String> allowedContentTypes;
    private final TextSplitterPort.SplitConfig splitConfig;
    private final boolean rejectPoisonedDocuments;
    private final org.hat.genaishield.core.ports.out.TenantPolicyRegistry tenantPolicy;
    private final boolean autoClassify;

    /** Role assigned when content forces a sensitive level but the caller named no readers. */
    private static final String AUTO_SENSITIVE_ROLE = "OPS";

    public DefaultIngestService(EmbeddingRouter router,
                                TextSplitterPort splitter,
                                VectorStorePort vectorStore,
                                AntivirusScannerPort antivirus,
                                AuditLogPort auditLog,
                                TextAnonymizerPort anonymizer,
                                ThreatSignalPort threats,
                                long maxBytes,
                                Set<String> allowedContentTypes,
                                TextSplitterPort.SplitConfig splitConfig) {
        this(router, splitter, vectorStore, antivirus, auditLog, anonymizer, threats,
                maxBytes, allowedContentTypes, splitConfig, false);
    }

    public DefaultIngestService(EmbeddingRouter router,
                                TextSplitterPort splitter,
                                VectorStorePort vectorStore,
                                AntivirusScannerPort antivirus,
                                AuditLogPort auditLog,
                                TextAnonymizerPort anonymizer,
                                ThreatSignalPort threats,
                                long maxBytes,
                                Set<String> allowedContentTypes,
                                TextSplitterPort.SplitConfig splitConfig,
                                boolean rejectPoisonedDocuments) {
        this(router, splitter, vectorStore, antivirus, auditLog, anonymizer, threats,
                maxBytes, allowedContentTypes, splitConfig, rejectPoisonedDocuments, null);
    }

    /** Full variant: the registry, when present, decides per tenant whether to reject poisoned documents. */
    public DefaultIngestService(EmbeddingRouter router,
                                TextSplitterPort splitter,
                                VectorStorePort vectorStore,
                                AntivirusScannerPort antivirus,
                                AuditLogPort auditLog,
                                TextAnonymizerPort anonymizer,
                                ThreatSignalPort threats,
                                long maxBytes,
                                Set<String> allowedContentTypes,
                                TextSplitterPort.SplitConfig splitConfig,
                                boolean rejectPoisonedDocuments,
                                org.hat.genaishield.core.ports.out.TenantPolicyRegistry tenantPolicy) {
        this(router, splitter, vectorStore, antivirus, auditLog, anonymizer, threats,
                maxBytes, allowedContentTypes, splitConfig, rejectPoisonedDocuments, tenantPolicy, false);
    }

    /** Full variant: autoClassify derives classification and roles from the content, not the caller's word. */
    public DefaultIngestService(EmbeddingRouter router,
                                TextSplitterPort splitter,
                                VectorStorePort vectorStore,
                                AntivirusScannerPort antivirus,
                                AuditLogPort auditLog,
                                TextAnonymizerPort anonymizer,
                                ThreatSignalPort threats,
                                long maxBytes,
                                Set<String> allowedContentTypes,
                                TextSplitterPort.SplitConfig splitConfig,
                                boolean rejectPoisonedDocuments,
                                org.hat.genaishield.core.ports.out.TenantPolicyRegistry tenantPolicy,
                                boolean autoClassify) {
        this.router = Objects.requireNonNull(router, "router");
        this.splitter = Objects.requireNonNull(splitter, "splitter");
        this.vectorStore = Objects.requireNonNull(vectorStore, "vectorStore");
        this.antivirus = Objects.requireNonNull(antivirus, "antivirus");
        this.auditLog = Objects.requireNonNull(auditLog, "auditLog");
        this.anonymizer = Objects.requireNonNull(anonymizer, "anonymizer");
        this.threats = Objects.requireNonNull(threats, "threats");
        this.maxBytes = maxBytes <= 0 ? 10 * 1024 * 1024 : maxBytes;
        this.allowedContentTypes = Set.copyOf(allowedContentTypes == null || allowedContentTypes.isEmpty()
                ? Set.of("text/plain", "text/markdown", "application/json")
                : allowedContentTypes);
        this.splitConfig = Objects.requireNonNullElse(splitConfig, new TextSplitterPort.SplitConfig(800, 100));
        this.rejectPoisonedDocuments = rejectPoisonedDocuments;
        this.tenantPolicy = tenantPolicy;
        this.autoClassify = autoClassify;
    }

    @Override
    public IngestResult ingest(ActorContext actor, IngestCommand command) {
        Objects.requireNonNull(actor, "actor");
        Objects.requireNonNull(command, "command");

        for (String key : command.attributes().keySet()) {
            if (VectorStorePort.ChunkMetadata.isReserved(key)) {
                throw new ForgedInputException("Reserved attribute: " + key);
            }
        }
        command.allowedRoles().forEach(role -> SafeIdentifier.require(role, "allowedRoles"));
        // Ingestion is a privileged act: a caller may only target roles it holds itself, so it
        // cannot plant a document aimed at readers it is not (F2). SafeIdentifier already refuses
        // "*", so the whole tenant cannot be targeted this way either.
        for (String role : command.allowedRoles()) {
            if (!actor.hasRole(role)) {
                throw new IllegalArgumentException("Cannot target a role you do not hold: " + role);
            }
        }
        // A sensitive document must name its readers: no silent opening to the whole tenant.
        if (command.allowedRoles().isEmpty()
                && (command.classification() == Classification.CONFIDENTIAL
                || command.classification() == Classification.RESTRICTED)) {
            throw new IllegalArgumentException("allowedRoles is required for " + command.classification() + " documents");
        }

        if (!allowedContentTypes.contains(command.contentType())) {
            throw new IllegalArgumentException("Unsupported content type: " + command.contentType());
        }

        if (command.sizeBytes() > 0 && command.sizeBytes() > maxBytes) {
            throw new IllegalArgumentException("File too large: " + command.sizeBytes());
        }

        byte[] bytes = readAll(command.stream(), maxBytes);

        AntivirusScannerPort.ScanResult scan = antivirus.scan(
                actor,
                new AntivirusScannerPort.ScanRequest(
                        command.filename(), command.contentType(), bytes.length, new ByteArrayInputStream(bytes)
                )
        );
        if (!scan.isAllowed()) {
            auditLog.logEvent(actor, "ingest.rejected", Map.of(
                    "filename", command.filename(),
                    "contentType", command.contentType(),
                    "verdict", scan.verdict().name()
            ));
            throw new IllegalArgumentException("File rejected by antivirus: " + scan.verdict());
        }

        String text = new String(bytes, StandardCharsets.UTF_8).trim();
        if (text.isBlank()) {
            throw new IllegalArgumentException("Empty document content");
        }

        // Ingest-time poison scan on the raw text: hidden characters and encoded payloads are still visible here,
        // before anonymisation strips them. The chat path re-checks chunks at query time; this catches the document
        // as it arrives, so a poisoned file need not wait to be read to be noticed.
        Set<String> poison = DocumentPoisonInspector.inspect(text);
        boolean reject = tenantPolicy != null
                ? tenantPolicy.effective(actor.identity().tenantId()).rejectPoisonedDocuments()
                : rejectPoisonedDocuments;
        if (!poison.isEmpty() && reject) {
            String categories = String.join(",", poison);
            threats.report(ThreatSignal.POISONED_DOCUMENT, "categories=" + categories);
            auditLog.logEvent(actor, "ingest.rejected", Map.of(
                    "filename", command.filename(),
                    "contentType", command.contentType(),
                    "reason", "poisoned",
                    "categories", categories
            ));
            throw new IllegalArgumentException("Document rejected: poisoning detected (" + categories + ")");
        }

        // Classify on the raw text, before anonymisation strips the very signals that set the level.
        Classification effectiveClassification = command.classification();
        List<String> effectiveRoles = command.allowedRoles();
        if (autoClassify) {
            DocumentClassifier.Result classified = DocumentClassifier.classify(text);
            effectiveClassification = DocumentClassifier.raise(command.classification(), classified.level());
            if (DocumentClassifier.requiresRoles(effectiveClassification) && effectiveRoles.isEmpty()) {
                // Content forces a sensitive level but the caller named no readers: lock it down, do not open it.
                effectiveRoles = List.of(AUTO_SENSITIVE_ROLE);
            }
            auditLog.logEvent(actor, "ingest.classified", Map.of(
                    "declared", command.classification().name(),
                    "effective", effectiveClassification.name(),
                    "categories", List.copyOf(classified.categories())
            ));
        }

        // Before chunking: both the embedding provider and the chat provider only see this version.
        text = anonymizer.anonymize(TextNormalizer.removeInvisible(text));
        if (text.isBlank()) {
            throw new IllegalArgumentException("Empty document content");
        }
        // Metadata can be sent to the embedding provider together with the text.
        String filename = anonymizer.anonymize(command.filename());

        List<String> chunks = splitter.split(text, splitConfig);
        if (chunks.isEmpty()) {
            throw new IllegalArgumentException("No chunks extracted");
        }

        EmbeddingPort embedding = router.embedding(command.provider());
        List<float[]> vectors = embedding.embedAll(chunks);

        DocumentRef doc = new DocumentRef(UUID.randomUUID().toString());
        List<VectorStorePort.EmbeddedChunk> embedded = new ArrayList<>();
        for (int i = 0; i < chunks.size(); i++) {
            String chunkId = "c" + (i + 1);
            Map<String, String> attrs = new HashMap<>(command.attributes());
            attrs.putIfAbsent("filename", filename);
            attrs.putIfAbsent("contentType", command.contentType());

            VectorStorePort.ChunkMetadata md = new VectorStorePort.ChunkMetadata(
                    actor.identity().tenantId(),
                    effectiveClassification,
                    effectiveRoles,
                    attrs
            );

            embedded.add(new VectorStorePort.EmbeddedChunk(
                    doc, chunkId, chunks.get(i), vectors.get(i), md
            ));
        }

        vectorStore.upsert(actor, embedded);
        // Kept, since a text about security can look the same. The uploader is the one to watch, not the readers.
        if (!poison.isEmpty()) {
            threats.report(ThreatSignal.POISONED_DOCUMENT,
                    "document=" + doc.id() + " categories=" + String.join(",", poison));
        }

        auditLog.logEvent(actor, "ingest.completed", Map.of(
                "documentId", doc.id(),
                "chunks", embedded.size(),
                "provider", command.provider().name()
        ));

        return new IngestResult(doc);
    }

    private static byte[] readAll(InputStream in, long maxBytes) {
        try {
            // Never load more than the limit, whatever size the client declared.
            byte[] buffer = in.readNBytes((int) Math.min(Integer.MAX_VALUE - 8L, maxBytes + 1));
            if (buffer.length > maxBytes) {
                throw new IllegalArgumentException("File too large: more than " + maxBytes + " bytes");
            }
            return buffer;
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read input stream", e);
        }
    }
}
