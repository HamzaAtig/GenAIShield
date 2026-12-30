package org.hat.genaishield.tests;

import org.hat.genaishield.infra.adapters.out.vector.TenantRowSecurity;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.MountableFile;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The database isolates tenants by itself, under the application filter. Runs against a real
 * PostgreSQL started with the init scripts that docker-compose uses, so the application role is
 * the one a deployment gets.
 */
@Testcontainers
class RowLevelSecurityIT {

    private static final String APP_USER = "genaishield_app";
    private static final String APP_PASSWORD = "row-level-security-test-only";

    @Container
    static PostgreSQLContainer<?> pg = new PostgreSQLContainer<>("pgvector/pgvector:pg16")
            .withDatabaseName("genaishield")
            .withUsername("genaishield")
            .withPassword("genaishield")
            .withEnv("GENAISHIELD_APP_DB_USER", APP_USER)
            .withEnv("GENAISHIELD_APP_DB_PASSWORD", APP_PASSWORD)
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("../../docker/initdb").toAbsolutePath().normalize()),
                    "/docker-entrypoint-initdb.d/");

    private static JdbcTemplate app;
    private static JdbcTemplate superuser;
    private static TenantRowSecurity rls;

    @BeforeAll
    static void setUp() {
        // One physical connection for the application role, as a pool would hand back the same one.
        SingleConnectionDataSource appDs = new SingleConnectionDataSource(pg.getJdbcUrl(), APP_USER, APP_PASSWORD, true);
        app = new JdbcTemplate(appDs);
        superuser = new JdbcTemplate(new DriverManagerDataSource(pg.getJdbcUrl(), pg.getUsername(), pg.getPassword()));

        // What the vector store runs at its first start, here as the application role.
        app.execute("CREATE EXTENSION IF NOT EXISTS vector");
        app.execute("CREATE EXTENSION IF NOT EXISTS hstore");
        app.execute("CREATE EXTENSION IF NOT EXISTS \"uuid-ossp\"");
        app.execute("CREATE SCHEMA IF NOT EXISTS public");
        app.execute("CREATE TABLE IF NOT EXISTS vector_store ("
                + "id uuid DEFAULT uuid_generate_v4() PRIMARY KEY, content text, metadata json, embedding vector(3))");

        rls = new TenantRowSecurity(app, new TransactionTemplate(new DataSourceTransactionManager(appDs)), "vector_store");
        rls.install();
        // Installing twice must be harmless: it runs at every start.
        rls.install();

        insert("tenant-a", "a1");
        insert("tenant-a", "a2");
        insert("tenant-b", "b1");
    }

    private static int insert(String rowTenant, String content) {
        return insertAs(rowTenant, rowTenant, content);
    }

    private static int insertAs(String sessionTenant, String rowTenant, String content) {
        return rls.run(sessionTenant, () -> app.update(
                "insert into vector_store (content, metadata, embedding) values (?, ?::json, '[1,2,3]')",
                content, "{\"tenantId\":\"" + rowTenant + "\"}"));
    }

    @Test
    void the_application_role_is_bound_by_the_policy_and_the_superuser_is_not() {
        assertFalse(rls.bypassed());
        TenantRowSecurity asSuperuser = new TenantRowSecurity(superuser,
                new TransactionTemplate(new DataSourceTransactionManager(superuser.getDataSource())), "vector_store");
        assertTrue(asSuperuser.bypassed());
        assertEquals(3, superuser.queryForObject("select count(*) from vector_store", Integer.class));
    }

    @Test
    void a_query_with_no_tenant_and_no_filter_sees_nothing() {
        assertEquals(0, app.queryForObject("select count(*) from vector_store", Integer.class));
    }

    @Test
    void a_tenant_sees_only_its_rows_even_when_the_query_forgets_its_filter() {
        List<String> a = rls.run("tenant-a", () -> app.queryForList("select content from vector_store order by content", String.class));
        List<String> b = rls.run("tenant-b", () -> app.queryForList("select content from vector_store order by content", String.class));
        assertEquals(List.of("a1", "a2"), a);
        assertEquals(List.of("b1"), b);
    }

    @Test
    void the_tenant_does_not_stay_on_the_connection_after_the_transaction() {
        rls.run("tenant-a", () -> app.queryForObject("select count(*) from vector_store", Integer.class));
        assertEquals(0, app.queryForObject("select count(*) from vector_store", Integer.class));
    }

    @Test
    void a_row_cannot_be_written_for_another_tenant() {
        assertThrows(DataAccessException.class, () -> insertAs("tenant-a", "tenant-b", "forged"));
        assertEquals(0, superuser.queryForObject(
                "select count(*) from vector_store where content = 'forged'", Integer.class));
    }

    @Test
    void the_rows_of_another_tenant_cannot_be_changed_or_deleted() {
        int updated = rls.run("tenant-a", () -> app.update(
                "update vector_store set content = 'stolen' where metadata->>'tenantId' = 'tenant-b'"));
        int deleted = rls.run("tenant-a", () -> app.update(
                "delete from vector_store where metadata->>'tenantId' = 'tenant-b'"));
        assertEquals(0, updated);
        assertEquals(0, deleted);
        assertEquals("b1", superuser.queryForObject(
                "select content from vector_store where metadata->>'tenantId' = 'tenant-b'", String.class));
    }
}
