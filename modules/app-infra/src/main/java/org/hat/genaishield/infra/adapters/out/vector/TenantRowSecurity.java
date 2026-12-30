package org.hat.genaishield.infra.adapters.out.vector;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Objects;
import java.util.function.Supplier;
import java.util.regex.Pattern;

/**
 * Tenant isolation enforced by the database, under the filter the application adds to each query.
 *
 * <p>A row-level security policy on the vector table lets a statement see, insert, change or
 * delete only the rows of the tenant named in the transaction setting {@code app.tenant_id}. The
 * adapter sets it at the start of each transaction. With no tenant set, the policy matches no row.
 * So a query that forgets its tenant filter returns nothing instead of every tenant's data.
 *
 * <p>PostgreSQL never applies a policy to a superuser or to a role with BYPASSRLS. The API must
 * connect with an ordinary role for this to protect anything: see {@link #bypassed()}.
 */
public final class TenantRowSecurity implements PgVectorStoreAdapter.TenantScope {

    static final String POLICY = "tenant_isolation";
    private static final Pattern IDENTIFIER = Pattern.compile("[a-z_][a-z0-9_]{0,62}");

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final String table;

    public TenantRowSecurity(JdbcTemplate jdbc, TransactionTemplate tx, String table) {
        this.jdbc = Objects.requireNonNull(jdbc, "jdbc");
        this.tx = Objects.requireNonNull(tx, "tx");
        // The name goes into DDL text, so it is checked against a strict shape first.
        if (table == null || !IDENTIFIER.matcher(table).matches()) {
            throw new IllegalArgumentException("Not a plain table name: " + table);
        }
        this.table = table;
    }

    /**
     * Runs the work in one transaction where the database knows the tenant. The setting is local
     * to the transaction, so nothing is left on the pooled connection afterwards.
     */
    @Override
    public <T> T run(String tenantId, Supplier<T> work) {
        Objects.requireNonNull(tenantId, "tenantId");
        return tx.execute(status -> {
            jdbc.queryForObject("select set_config('app.tenant_id', ?, true)", String.class, tenantId);
            return work.get();
        });
    }

    /** Turns row-level security on for the table and (re)creates the policy. Safe to run at every start. */
    public void install() {
        String condition = "(metadata->>'tenantId') = current_setting('app.tenant_id', true)";
        tx.executeWithoutResult(status -> {
            jdbc.execute("ALTER TABLE " + table + " ENABLE ROW LEVEL SECURITY");
            // FORCE: the policy also binds the role that owns the table, which is the API's role.
            jdbc.execute("ALTER TABLE " + table + " FORCE ROW LEVEL SECURITY");
            jdbc.execute("DROP POLICY IF EXISTS " + POLICY + " ON " + table);
            jdbc.execute("CREATE POLICY " + POLICY + " ON " + table
                    + " USING (" + condition + ") WITH CHECK (" + condition + ")");
        });
    }

    /** True when the connected role is a superuser or has BYPASSRLS: the policy then does nothing. */
    public boolean bypassed() {
        Boolean bypass = jdbc.queryForObject(
                "select rolsuper or rolbypassrls from pg_roles where rolname = current_user", Boolean.class);
        return bypass == null || bypass;
    }
}
