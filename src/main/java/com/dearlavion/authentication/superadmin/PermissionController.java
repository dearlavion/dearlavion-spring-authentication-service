package com.dearlavion.authentication.superadmin;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.access.PermissionDef;
import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.common.exception.ConflictException;
import com.dearlavion.authentication.common.exception.NotFoundException;
import com.dearlavion.authentication.tenant.TenantService;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** The permission catalog: one collection, each entry saying which projects may use it. Built-ins can't be changed. */
@RestController
@RequestMapping("/superadmin/permissions")
@RequiredArgsConstructor
public class PermissionController {

    private static final int MAX_PAGE_SIZE = 100;
    private static final Pattern NAME = Pattern.compile("^[A-Za-z][A-Za-z0-9]*([._-][A-Za-z0-9]+)*$");

    /** {@code name} is saved as the id. */
    public record PermissionRequest(String name, String description, List<String> projects) {}
    public record PermissionPage(List<PermissionDef> items, long total, int page, int size) {}

    private final TenantService tenants;
    private final ScopeResolver scopes;
    private final AuditLog audit;

    /**
     * {@code customer}: omit for all, {@code *} for those open to every project, or a project for what its roles may use.
     * {@code project}: only those that name this project, leaving out the ones open to every project.
     */
    @GetMapping
    public PermissionPage list(@RequestParam(required = false) String customer,
                               @RequestParam(required = false) String project,
                               @RequestParam(required = false) String q,
                               @RequestParam(defaultValue = "0") int page,
                               @RequestParam(defaultValue = "20") int size) {
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int pageIndex = Math.max(0, page);
        List<Criteria> all = new ArrayList<>();
        if (ScopeResolver.DEFAULTS.equals(customer)) {
            all.add(Criteria.where("projects").is(PermissionDef.ALL));
        } else if (customer != null && !customer.isBlank()) {
            all.add(Criteria.where("projects").in(PermissionDef.ALL, scopes.scope(customer)));
        }
        if (project != null && !project.isBlank()) {
            all.add(Criteria.where("projects").is(scopes.scope(project)));
        }
        if (q != null && !q.isBlank()) {
            String pattern = ".*" + Pattern.quote(q.trim()) + ".*";
            all.add(new Criteria().orOperator(Criteria.where("id").regex(pattern, "i"), Criteria.where("description").regex(pattern, "i")));
        }
        Criteria match = all.isEmpty() ? new Criteria() : new Criteria().andOperator(all);
        MongoTemplate db = tenants.defaultsDb();
        Query query = Query.query(match).with(Sort.by("id")).skip((long) pageIndex * pageSize).limit(pageSize);
        return new PermissionPage(db.find(query, PermissionDef.class), db.count(Query.query(match), PermissionDef.class), pageIndex, pageSize);
    }

    @PostMapping
    public PermissionDef create(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                @RequestBody PermissionRequest body) {
        if (body == null) throw new BadRequestException("Nothing to create");
        String name = cleanName(body.name());
        checkNameFree(name, null);
        PermissionDef permission = new PermissionDef(name, cleanDescription(body.description()), false,
                cleanProjects(body.projects(), List.of()), actor.username(), Instant.now());
        insert(permission);
        record(actor, "PERMISSION_CREATE", name, null, summary(permission));
        return permission;
    }

    @PatchMapping("/{id}")
    public PermissionDef update(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                @PathVariable String id, @RequestBody PermissionRequest body) {
        PermissionDef permission = editable(id);
        if (body == null) throw new BadRequestException("Nothing to update");
        String before = summary(permission);
        String name = body.name() == null || body.name().trim().equals(id) ? id : cleanName(body.name());
        if (body.description() != null) permission.setDescription(cleanDescription(body.description()));
        if (body.projects() != null) {
            List<String> projects = cleanProjects(body.projects(), permission.getProjects());
            permission.setProjects(projects);
            checkStillAvailable(permission);
        }
        MongoTemplate db = tenants.defaultsDb();
        if (name.equals(id)) {
            db.save(permission);
        } else {
            // An id can't change in Mongo: add the new one, point the roles at it, then remove the old one.
            checkNameFree(name, id);
            permission.setId(name);
            insert(permission);
            Query linked = Query.query(Criteria.where("permissionKeys").is(id));
            Update rename = new Update().set("permissionKeys.$", name);
            for (String scope : scopes.allScopes()) {
                scopes.db(scope).updateMulti(linked, rename, PermissionRole.class);
            }
            db.remove(Query.query(Criteria.where("id").is(id)), PermissionDef.class);
        }
        record(actor, "PERMISSION_UPDATE", name, before, summary(permission));
        return permission;
    }

    @DeleteMapping("/{id}")
    public Map<String, String> delete(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                      @PathVariable String id) {
        PermissionDef permission = editable(id);
        long linked = 0;
        for (String scope : scopes.allScopes()) linked += rolesLinking(scope, id);
        if (linked > 0) throw new ConflictException("Linked to " + linked + (linked == 1 ? " role" : " roles") + "; unlink it first");
        tenants.defaultsDb().remove(permission);
        record(actor, "PERMISSION_DELETE", id, summary(permission), null);
        return Map.of("message", "Permission deleted");
    }

    private PermissionDef editable(String id) {
        PermissionDef permission = tenants.defaultsDb().findById(id, PermissionDef.class);
        if (permission == null) throw new NotFoundException("Permission not found");
        if (permission.isBuiltIn()) throw new BadRequestException("Built-in permissions can't be changed or deleted");
        return permission;
    }

    private void insert(PermissionDef permission) {
        try {
            tenants.defaultsDb().insert(permission);
        } catch (DuplicateKeyException e) {
            throw new ConflictException("A permission named \"" + permission.getId() + "\" already exists");
        }
    }

    /** Names are unique ignoring case, so {@code orders.read} and {@code Orders.Read} can't both exist. */
    private void checkNameFree(String name, String excludeId) {
        Query query = Query.query(Criteria.where("id").regex("^" + Pattern.quote(name) + "$", "i"));
        for (PermissionDef found : tenants.defaultsDb().find(query, PermissionDef.class)) {
            if (!found.getId().equals(excludeId)) throw new ConflictException("A permission named \"" + found.getId() + "\" already exists");
        }
    }

    /** Taking a project away is refused while one of that project's roles (or a default role, for ALL) still links it. */
    private void checkStillAvailable(PermissionDef permission) {
        for (String scope : scopes.allScopes()) {
            String project = ScopeResolver.DEFAULTS.equals(scope) ? null : scope;
            if (!permission.availableTo(project) && rolesLinking(scope, permission.getId()) > 0) {
                throw new ConflictException("Still linked to a role in " + scopes.label(scope) + "; unlink it first");
            }
        }
    }

    private long rolesLinking(String scope, String name) {
        return scopes.db(scope).count(Query.query(Criteria.where("permissionKeys").is(name)), PermissionRole.class);
    }

    private static String cleanName(String raw) {
        String name = raw == null ? "" : raw.trim();
        if (name.length() < 2 || name.length() > 60 || !NAME.matcher(name).matches()) {
            throw new BadRequestException("Name must be 2-60 letters, numbers, dots, dashes or underscores, like ORDERS_READ");
        }
        if (AccessService.RENAMED.containsKey(name.toLowerCase())) throw new BadRequestException("\"" + name + "\" is a reserved name");
        return name;
    }

    private static String cleanDescription(String description) {
        if (description == null || description.isBlank()) return null;
        if (description.trim().length() > 200) throw new BadRequestException("Description is too long (200 characters at most)");
        return description.trim();
    }

    /** ALL or configured projects. A project already on the permission is kept even if it has left the configuration since. */
    private List<String> cleanProjects(List<String> wanted, List<String> current) {
        if (wanted == null) return new ArrayList<>();
        if (wanted.contains(PermissionDef.ALL)) return new ArrayList<>(List.of(PermissionDef.ALL));
        List<String> unknown = wanted.stream().filter(p -> !tenants.projects().contains(p) && !current.contains(p)).toList();
        if (!unknown.isEmpty()) throw new BadRequestException("Unknown customer: " + unknown.get(0));
        return new ArrayList<>(wanted.stream().distinct().sorted().toList());
    }

    private void record(SuperAdminRequestUser actor, String action, String name, String before, String after) {
        audit.record(actor.username(), action, scopes.label(ScopeResolver.DEFAULTS), name, before, after);
    }

    private static String summary(PermissionDef p) {
        return p.getId() + " [" + String.join(", ", p.getProjects() == null ? List.of() : p.getProjects()) + "]"
                + (p.getDescription() == null ? "" : " — " + p.getDescription());
    }
}
