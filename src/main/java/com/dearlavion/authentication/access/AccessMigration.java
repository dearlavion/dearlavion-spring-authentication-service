package com.dearlavion.authentication.access;

import com.dearlavion.authentication.superadmin.PermissionRole;
import com.dearlavion.authentication.tenant.TenantService;
import lombok.RequiredArgsConstructor;
import org.bson.Document;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Moves permissions in the old format (a {@code key} field, one {@code permissions} collection per database) into the single
 * {@code permissions} collection of the security tenant's database, and rewrites the old built-in names that roles link
 * ({@code read}, {@code create}, {@code update}, {@code delete}, {@code modify}) to the {@code BASIC_*} ones. Old documents are
 * copied to {@code permissions_old} before they are removed. A failure is logged and retried on the next start.
 */
@Component
@RequiredArgsConstructor
public class AccessMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AccessMigration.class);
    private static final String COLLECTION = "permissions";
    private static final String BACKUP_COLLECTION = "permissions_old";

    private final TenantService tenants;

    @Override
    public void run(ApplicationArguments args) {
        try {
            migrate();
        } catch (RuntimeException e) {
            log.warn("Could not migrate permissions to the new format; it will be retried on the next start", e);
        }
    }

    public void migrate() {
        MongoTemplate defaults = tenants.defaultsDb();
        move(defaults, defaults, PermissionDef.ALL);
        rewriteRoles(defaults);
        for (String project : tenants.projects()) {
            MongoTemplate db = tenants.rawDb(project);
            move(db, defaults, project);
            rewriteRoles(db);
        }
    }

    /** Old documents are recognised by {@code key}; the current ones share the collection name in the security database. */
    private void move(MongoTemplate from, MongoTemplate defaults, String project) {
        Query oldFormat = Query.query(Criteria.where("key").exists(true));
        if (!from.exists(oldFormat, COLLECTION)) return;
        List<Document> found = from.find(oldFormat, Document.class, COLLECTION);
        found.forEach(old -> from.save(old, BACKUP_COLLECTION));
        // The old unique index on `key` would reject a second document without one.
        from.indexOps(COLLECTION).getIndexInfo().stream()
                .filter(index -> index.getName().equals("key_1"))
                .forEach(index -> from.indexOps(COLLECTION).dropIndex(index.getName()));
        for (Document old : found) {
            String name = old.getString("key");
            if (name == null || AccessService.RENAMED.containsKey(name)) continue;
            Date created = old.getDate("createdAt");
            try {
                defaults.insert(new PermissionDef(name, old.getString("description"), false, new ArrayList<>(List.of(project)),
                        old.getString("createdBy"), created == null ? Instant.now() : created.toInstant()));
            } catch (DuplicateKeyException e) {
                // Another project had the same name, or an earlier run stopped half way.
                defaults.updateFirst(Query.query(Criteria.where("id").is(name).and("builtIn").is(false)),
                        new Update().addToSet("projects", project), PermissionDef.class);
            }
        }
        from.remove(oldFormat, COLLECTION);
        // The old index may have stopped the built-ins from being seeded.
        tenants.seedBuiltInPermissions();
    }

    private void rewriteRoles(MongoTemplate db) {
        Query linked = Query.query(Criteria.where("permissionKeys").in(AccessService.RENAMED.keySet()));
        for (PermissionRole role : db.find(linked, PermissionRole.class)) {
            Set<String> keys = new LinkedHashSet<>();
            role.getPermissionKeys().forEach(k -> keys.addAll(AccessService.RENAMED.getOrDefault(k, List.of(k))));
            role.setPermissionKeys(new ArrayList<>(keys));
            db.save(role);
        }
    }
}
