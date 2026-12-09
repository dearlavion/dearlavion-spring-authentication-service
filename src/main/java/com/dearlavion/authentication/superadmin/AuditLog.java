package com.dearlavion.authentication.superadmin;

import com.dearlavion.authentication.tenant.TenantService;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

/** Appends to the security tenant's audit_log collection, which keeps only the latest {@value #KEEP} entries. */
@Service
@RequiredArgsConstructor
public class AuditLog implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AuditLog.class);
    /** How many entries are kept; older ones are deleted. */
    public static final int KEEP = 100;

    private final TenantService tenants;

    public void record(String actor, String action, String customer, String target, String before, String after) {
        tenants.db(tenants.securityTenant()).insert(new AuditEntry(null, Instant.now(), actor, action, customer, target, before, after));
        prune();
    }

    /** Deletes every entry older than the latest {@value #KEEP}. */
    public void prune() {
        var db = tenants.db(tenants.securityTenant());
        List<AuditEntry> old = db.find(Query.query(new Criteria()).with(Sort.by(Sort.Direction.DESC, "at", "id")).skip(KEEP), AuditEntry.class);
        if (old.isEmpty()) return;
        db.remove(Query.query(Criteria.where("id").in(old.stream().map(AuditEntry::getId).toList())), AuditEntry.class);
        log.info("Audit log trimmed: {} older entries deleted, latest {} kept", old.size(), KEEP);
    }

    /** Trims whatever piled up before the limit existed. */
    @Override
    public void run(ApplicationArguments args) {
        try {
            prune();
        } catch (RuntimeException e) {
            log.warn("Could not trim the audit log; it will be trimmed on the next entry", e);
        }
    }
}
