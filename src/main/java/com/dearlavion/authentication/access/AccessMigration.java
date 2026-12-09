package com.dearlavion.authentication.access;

import com.dearlavion.authentication.superadmin.Role;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.User;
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
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;

/**
 * Brings older data to the current shape: one {@code permissions} and one {@code roles} collection in the security tenant's
 * database, with the name as id. Old documents are copied to {@code permissions_old} / {@code roles_old} before they are
 * removed. A failure is logged and retried on the next start.
 */
@Component
@RequiredArgsConstructor
public class AccessMigration implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AccessMigration.class);
    private static final String COLLECTION = "permissions";
    private static final String BACKUP_COLLECTION = "permissions_old";
    private static final String ROLES = "roles";
    private static final String ROLES_BACKUP = "roles_old";

    private final TenantService tenants;

    @Override
    public void run(ApplicationArguments args) {
        try {
            migrate();
        } catch (RuntimeException e) {
            log.warn("Could not migrate permissions and roles to the new format; it will be retried on the next start", e);
        }
    }

    public void migrate() {
        MongoTemplate defaults = tenants.defaultsDb();
        // The field was first called `projects`.
        defaults.updateMulti(Query.query(Criteria.where("projects").exists(true)), new Update().rename("projects", "customers"), COLLECTION);
        move(defaults, defaults, PermissionDef.ALL);
        for (String project : tenants.projects()) {
            move(tenants.rawDb(project), defaults, project);
        }
        moveRoles(defaults, defaults, PermissionDef.ALL);
        for (String project : tenants.projects()) {
            moveRoles(tenants.rawDb(project), defaults, project);
        }
        // The old unique index on `name` may have stopped the second built-in from being seeded.
        tenants.seedBuiltInRoles();
        dropApprovalState();
        mergeRoleFields();
    }

    /**
     * {@code activeProfile}, {@code roleId} and the old READ/MODIFY/BOTH/NONE {@code permission} become one {@code role}: the role they
     * held, else SUPERADMIN for a superadmin, else ADMIN for an old admin (none stored meant full access, which ADMIN gives), else USER.
     * An old admin limited to READ, MODIFY or NONE has no matching role, so they become USER (logged). The old {@code permission} is
     * dropped: users now carry {@code permissions}, which start as BASIC_READ. Safe to run on every start.
     */
    private void mergeRoleFields() {
        List<MongoTemplate> databases = new ArrayList<>();
        databases.add(tenants.defaultsDb());
        tenants.projects().forEach(project -> databases.add(tenants.rawDb(project)));
        for (MongoTemplate db : databases) {
            Criteria noRole = Criteria.where("role").exists(false);
            db.updateMulti(Query.query(noRole.and("activeProfile").is("SUPERADMIN")), new Update().set("role", Role.SUPERADMIN), "users");
            for (Object held : db.getCollection("users").distinct("roleId", String.class)) {
                if (held == null) continue;
                db.updateMulti(Query.query(Criteria.where("role").exists(false).and("roleId").is(held)), new Update().set("role", held), "users");
            }
            Criteria oldAdmin = Criteria.where("role").exists(false).and("activeProfile").in("ADMIN", "STAFF");
            long limited = db.updateMulti(Query.query(new Criteria().andOperator(oldAdmin, Criteria.where("permission").in("READ", "MODIFY", "NONE"))),
                    new Update().set("role", Role.USER), "users").getModifiedCount();
            if (limited > 0) log.warn("{} old admin(s) were limited to READ, MODIFY or NONE; they are now plain users, give them a role", limited);
            db.updateMulti(Query.query(Criteria.where("role").exists(false).and("activeProfile").in("ADMIN", "STAFF")), new Update().set("role", Role.ADMIN), "users");
            db.updateMulti(Query.query(Criteria.where("role").exists(false)), new Update().set("role", Role.USER), "users");
            db.updateMulti(Query.query(new Criteria().orOperator(Criteria.where("activeProfile").exists(true), Criteria.where("roleId").exists(true),
                    Criteria.where("permission").exists(true), Criteria.where("bio").exists(true))),
                    new Update().unset("activeProfile").unset("roleId").unset("permission").unset("bio"), "users");
        }
    }

    /**
     * There is no admin request any more: an account that was still waiting or rejected stays out (inactive), the rest
     * just lose the old {@code status}, and customers lose the stored request count.
     */
    private void dropApprovalState() {
        for (String project : tenants.projects()) {
            MongoTemplate db = tenants.rawDb(project);
            db.updateMulti(Query.query(Criteria.where("status").in("PENDING", "REJECTED")), new Update().set("active", false), "users");
            db.updateMulti(Query.query(Criteria.where("status").exists(true)), new Update().unset("status"), "users");
        }
        tenants.defaultsDb().updateMulti(Query.query(Criteria.where("request").exists(true)), new Update().unset("request"), "customers");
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
                        new Update().addToSet("customers", project), PermissionDef.class);
            }
        }
        from.remove(oldFormat, COLLECTION);
        // The old index may have stopped the built-ins from being seeded.
        tenants.seedBuiltInPermissions();
    }

    /**
     * Old roles (recognised by {@code name}; one collection per database, with a generated id) become documents of the single
     * collection, with the name as id. Admin and User become the built-in ADMIN and USER. Holders are moved to the new id.
     */
    private void moveRoles(MongoTemplate from, MongoTemplate defaults, String scope) {
        Query oldFormat = Query.query(Criteria.where("name").exists(true));
        List<Document> found = from.find(oldFormat, Document.class, ROLES);
        found.forEach(old -> from.save(old, ROLES_BACKUP));
        from.indexOps(ROLES).getIndexInfo().stream()
                .filter(index -> index.getName().equals("name_1"))
                .forEach(index -> from.indexOps(ROLES).dropIndex(index.getName()));
        for (Document old : found) {
            String id = newRoleId(old, defaults, scope);
            List<String> holders = scope.equals(PermissionDef.ALL) ? tenants.projects() : List.of(scope);
            Query holding = Query.query(Criteria.where("roleId").is(old.get("_id").toString()));
            holders.forEach(customer -> tenants.rawDb(customer).updateMulti(holding, new Update().set("roleId", id), User.class));
            from.remove(Query.query(Criteria.where("_id").is(old.get("_id"))), ROLES);
        }
    }

    private String newRoleId(Document old, MongoTemplate defaults, String scope) {
        String name = old.getString("name").trim();
        if (old.getBoolean("builtIn", false)) return name.toUpperCase();
        String id = name.replaceAll("[^A-Za-z0-9._-]+", "_");
        List<String> permissions = new ArrayList<>();
        for (String key : old.getList("permissionKeys", String.class, List.of())) {
            permissions.addAll(AccessService.RENAMED.getOrDefault(key, List.of(key)));
        }
        List<String> distinct = new ArrayList<>(new LinkedHashSet<>(permissions));
        Role existing = defaults.findById(id, Role.class);
        // Two customers can each have had a role of this name; they share it only if it grants the same.
        if (existing != null && (existing.isBuiltIn() || !new HashSet<>(existing.getPermissions()).equals(new HashSet<>(distinct)))) {
            id = id + "_" + (scope.equals(PermissionDef.ALL) ? "default" : scope);
            existing = defaults.findById(id, Role.class);
        }
        if (existing == null) {
            Date created = old.getDate("createdAt");
            defaults.insert(new Role(id, old.getString("description"), false, new ArrayList<>(List.of(scope)), distinct,
                    old.getString("createdBy"), created == null ? Instant.now() : created.toInstant()));
        } else if (!existing.availableTo(scope)) {
            defaults.updateFirst(Query.query(Criteria.where("id").is(id)), new Update().addToSet("customers", scope), Role.class);
        }
        return id;
    }
}
