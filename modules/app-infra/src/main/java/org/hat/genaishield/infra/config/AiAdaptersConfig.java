package org.hat.genaishield.infra.config;

import org.hat.genaishield.core.ports.out.AiGenerationPort;
import org.hat.genaishield.core.ports.out.EmbeddingPort;
import org.hat.genaishield.core.ports.out.ThreatSignalPort;
import org.hat.genaishield.core.ports.out.VectorStorePort;
import org.hat.genaishield.infra.adapters.embedding.MistralEmbeddingAdapter;
import org.hat.genaishield.infra.adapters.out.chat.MistralGenerationAdapter;
import org.hat.genaishield.infra.adapters.out.chat.OllamaGenerationAdapter;
import org.hat.genaishield.infra.adapters.embedding.OllamaEmbeddingAdapter;
import org.hat.genaishield.infra.adapters.out.vector.PgVectorStoreAdapter;
import org.hat.genaishield.infra.adapters.out.vector.TenantRowSecurity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.mistralai.MistralAiChatModel;
import org.springframework.ai.mistralai.MistralAiEmbeddingModel;
import org.springframework.ai.ollama.OllamaChatModel;
import org.springframework.ai.ollama.OllamaEmbeddingModel;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class AiAdaptersConfig {

    private static final Logger LOG = LoggerFactory.getLogger(AiAdaptersConfig.class);

    // --- Ports ---
    @Bean
    @ConditionalOnBean(type = "org.springframework.ai.mistralai.MistralAiChatModel")
    public AiGenerationPort mistralGenerationPort(MistralAiChatModel model) {
        return new MistralGenerationAdapter(ChatClient.builder(model).build());
    }

    @Bean
    @ConditionalOnBean(type = "org.springframework.ai.ollama.OllamaChatModel")
    public AiGenerationPort ollamaGenerationPort(OllamaChatModel model) {
        return new OllamaGenerationAdapter(ChatClient.builder(model).build());
    }

    @Bean
    @ConditionalOnBean(type = "org.springframework.ai.mistralai.MistralAiEmbeddingModel")
    public EmbeddingPort mistralEmbeddingPort(MistralAiEmbeddingModel model) {
        return new MistralEmbeddingAdapter(model);
    }

    @Bean
    @ConditionalOnBean(type = "org.springframework.ai.ollama.OllamaEmbeddingModel")
    public EmbeddingPort ollamaEmbeddingPort(OllamaEmbeddingModel model) {
        return new OllamaEmbeddingAdapter(model);
    }

    /**
     * The vector store is a parameter so that its table exists before the policy is installed.
     *
     * <p>Row-level security only binds an ordinary database role. When the API connects as a
     * superuser the policy is installed but does nothing: this is logged, and it stops the start
     * when genaishield.isolation.require-rls is true.
     */
    @Bean
    public VectorStorePort vectorStorePort(VectorStore vectorStore,
                                           ThreatSignalPort threatSignalPort,
                                           ObjectProvider<JdbcTemplate> jdbc,
                                           ObjectProvider<PlatformTransactionManager> transactions,
                                           @Value("${spring.ai.vectorstore.pgvector.table-name:vector_store}") String table,
                                           @Value("${genaishield.isolation.require-rls:false}") boolean requireRls) {
        JdbcTemplate template = jdbc.getIfAvailable();
        PlatformTransactionManager manager = transactions.getIfAvailable();
        if (template == null || manager == null) {
            if (requireRls) {
                throw new IllegalStateException("Row-level security is required but no database access is configured");
            }
            LOG.warn("Tenant isolation: application filter only, no database access to install row-level security");
            return new PgVectorStoreAdapter(vectorStore, threatSignalPort);
        }
        TenantRowSecurity rls = new TenantRowSecurity(template, new TransactionTemplate(manager), table);
        try {
            rls.install();
            if (rls.bypassed()) {
                if (requireRls) {
                    throw new IllegalStateException("Row-level security is required, but the database role is a "
                            + "superuser or has BYPASSRLS. Connect the API with an ordinary role.");
                }
                LOG.warn("Tenant isolation: the database role bypasses row-level security (superuser or BYPASSRLS). "
                        + "Only the application filter isolates tenants. Connect with an ordinary role to enforce it.");
            } else {
                LOG.info("Tenant isolation: row-level security is enforced on {}", table);
            }
        } catch (org.springframework.dao.DataAccessException e) {
            if (requireRls) {
                throw new IllegalStateException("Row-level security is required but could not be installed on " + table, e);
            }
            LOG.warn("Tenant isolation: row-level security could not be installed on {} ({}). "
                    + "Only the application filter isolates tenants.", table, e.getMostSpecificCause().getMessage());
        }
        return new PgVectorStoreAdapter(vectorStore, threatSignalPort, rls);
    }
}
