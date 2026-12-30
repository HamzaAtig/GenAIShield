package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.AuditLogPort;
import org.hat.genaishield.core.ports.out.AuditQueryPort;

/** One object writes the audit events and reads them back, wherever they are kept. */
public interface AuditStore extends AuditLogPort, AuditQueryPort {
}
