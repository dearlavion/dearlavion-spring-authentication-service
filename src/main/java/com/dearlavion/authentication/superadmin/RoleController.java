package com.dearlavion.authentication.superadmin;

import com.dearlavion.authentication.access.PermissionDef;
import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.common.exception.ConflictException;
import com.dearlavion.authentication.common.exception.NotFoundException;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.UserService;
import com.dearlavion.authentication.user.model.Role;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** The roles: one collection, each saying which customers can assign it. Built-ins can't be changed. Behind {@link SuperAdminAuthFilter}. */
@RestController
@RequestMapping("/superadmin/roles")
@RequiredArgsConstructor
public class RoleController {

    private static final int MAX_PAGE_SIZE = 100;
    private static final Pattern NAME = Pattern.compile("^[A-Za-z][A-Za-z0-9]*([._-][A-Za-z0-9]+)*$");

    /** {@code name} is saved as the id. For a PATCH every field is optional. */
    public record RoleRequest(String name, String description, List<String> customers, List<String> permissions) {}
    public record RolePage(List<PermissionRole> items, long total, int page, int size) {}

    private final TenantService tenants;
    private final UserService userService;
    private final AuditLog audit;

    /** {@code customer}: only those it can assign (its own and the ALL ones). {@code only}: only those that name it. */
    @GetMapping
    public RolePage list(@RequestParam(required = false) String customer,
                         @RequestParam(required = false) String only,
                         @RequestParam(required = false) String q,
                         @RequestParam(defaultValue = "0") int page,
                         @RequestParam(defaultValue = "20") int size) {
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int pageIndex = Math.max(0, page);
        List<Criteria> all = new ArrayList<>();
        if (customer != null && !customer.isBlank()) {
            all.add(Criteria.where("customers").in(PermissionDef.ALL, tenants.assertCustomer(customer)));
        }
        if (only != null && !only.isBlank()) {
            all.add(Criteria.where("customers").is(tenants.assertCustomer(only)));
        }
        if (q != null && !q.isBlank()) {
            String pattern = ".*" + Pattern.quote(q.trim()) + ".*";
            all.add(new Criteria().orOperator(Criteria.where("id").regex(pattern, "i"), Criteria.where("description").regex(pattern, "i")));
        }
        Criteria match = all.isEmpty() ? new Criteria() : new Criteria().andOperator(all);
        MongoTemplate db = tenants.defaultsDb();
        Query query = Query.query(match).with(Sort.by("id")).skip((long) pageIndex * pageSize).limit(pageSize);
        return new RolePage(db.find(query, PermissionRole.class), db.count(Query.query(match), PermissionRole.class), pageIndex, pageSize);
    }

    @PostMapping
    public PermissionRole create(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                 @RequestBody RoleRequest body) {
        if (body == null) throw new BadRequestException("Nothing to create");
        String name = cleanName(body.name());
        checkNameFree(name, null);
        List<String> customers = cleanCustomers(body.customers(), List.of());
        PermissionRole role = new PermissionRole(name, cleanDescription(body.description()), false, customers,
                cleanPermissions(body.permissions(), customers), actor.username(), Instant.now());
        insert(role);
        audit.record(actor.username(), "ROLE_CREATE", PermissionDef.ALL, name, null, summary(role));
        return role;
    }

    @PatchMapping("/{id}")
    public PermissionRole update(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                 @PathVariable String id, @RequestBody RoleRequest body) {
        PermissionRole role = editable(id);
        if (body == null) throw new BadRequestException("Nothing to update");
        String before = summary(role);
        Role previousType = role.accountType();
        String name = body.name() == null || body.name().trim().equals(id) ? id : cleanName(body.name());
        if (body.description() != null) role.setDescription(cleanDescription(body.description()));
        if (body.customers() != null) {
            List<String> customers = cleanCustomers(body.customers(), role.getCustomers());
            // Nobody may be left holding a role their customer can no longer assign.
            for (String customer : tenants.projects()) {
                boolean kept = customers.contains(PermissionDef.ALL) || customers.contains(customer);
                if (!kept && userService.countWithRole(customer, id) > 0) {
                    throw new ConflictException("Users in " + customer + " hold this role; give them another role first");
                }
            }
            role.setCustomers(customers);
        }
        // Checked again even if only the customers changed, since that can rule a permission out.
        role.setPermissions(cleanPermissions(body.permissions() != null ? body.permissions() : role.getPermissions(), role.getCustomers()));
        MongoTemplate db = tenants.defaultsDb();
        if (name.equals(id)) {
            db.save(role);
        } else {
            // An id can't change in Mongo: add the new one, move its holders, then remove the old one.
            checkNameFree(name, id);
            role.setId(name);
            insert(role);
            tenants.projects().forEach(customer -> userService.renameRole(customer, id, name));
            db.remove(Query.query(Criteria.where("id").is(id)), PermissionRole.class);
        }
        if (role.accountType() != previousType) {
            Role type = role.accountType();
            tenants.projects().forEach(customer -> userService.syncAccountType(customer, role.getId(), type));
        }
        audit.record(actor.username(), "ROLE_UPDATE", PermissionDef.ALL, name, before, summary(role));
        return role;
    }

    @DeleteMapping("/{id}")
    public Map<String, String> delete(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                      @PathVariable String id) {
        PermissionRole role = editable(id);
        long holders = tenants.projects().stream().mapToLong(customer -> userService.countWithRole(customer, id)).sum();
        if (holders > 0) throw new ConflictException(holders + (holders == 1 ? " user holds" : " users hold") + " this role; give them another role first");
        tenants.defaultsDb().remove(Query.query(Criteria.where("id").is(id)), PermissionRole.class);
        audit.record(actor.username(), "ROLE_DELETE", PermissionDef.ALL, id, summary(role), null);
        return Map.of("message", "Role deleted");
    }

    private PermissionRole editable(String id) {
        PermissionRole role = tenants.defaultsDb().findById(id, PermissionRole.class);
        if (role == null) throw new NotFoundException("Role not found");
        if (role.isBuiltIn()) throw new BadRequestException("Built-in roles can't be changed or deleted");
        return role;
    }

    private void insert(PermissionRole role) {
        try {
            tenants.defaultsDb().insert(role);
        } catch (DuplicateKeyException e) {
            throw new ConflictException("A role named \"" + role.getId() + "\" already exists");
        }
    }

    /** Names are unique ignoring case. */
    private void checkNameFree(String name, String excludeId) {
        Query query = Query.query(Criteria.where("id").regex("^" + Pattern.quote(name) + "$", "i"));
        for (PermissionRole found : tenants.defaultsDb().find(query, PermissionRole.class)) {
            if (!found.getId().equals(excludeId)) throw new ConflictException("A role named \"" + found.getId() + "\" already exists");
        }
    }

    private static String cleanName(String raw) {
        String name = raw == null ? "" : raw.trim();
        if (name.length() < 2 || name.length() > 60 || !NAME.matcher(name).matches()) {
            throw new BadRequestException("Name must be 2-60 letters, numbers, dots, dashes or underscores, like STORE_MANAGER");
        }
        if (name.equalsIgnoreCase(PermissionDef.ALL)) throw new BadRequestException("\"" + name + "\" is a reserved name");
        return name;
    }

    private static String cleanDescription(String description) {
        if (description == null || description.isBlank()) return null;
        if (description.trim().length() > 200) throw new BadRequestException("Description is too long (200 characters at most)");
        return description.trim();
    }

    /** {@code ["ALL"]}, a list of customers, or empty (nobody can assign it yet). */
    private List<String> cleanCustomers(List<String> wanted, List<String> current) {
        if (wanted == null) return new ArrayList<>();
        List<String> clean = wanted.stream().filter(c -> c != null && !c.isBlank()).map(String::trim).distinct().sorted().toList();
        if (clean.contains(PermissionDef.ALL)) return new ArrayList<>(List.of(PermissionDef.ALL));
        List<String> unknown = clean.stream().filter(c -> !tenants.projects().contains(c) && (current == null || !current.contains(c))).toList();
        if (!unknown.isEmpty()) throw new BadRequestException("Unknown customer: " + unknown.get(0));
        return new ArrayList<>(clean);
    }

    /** Each must exist and be open to every customer of the role. ALL is reserved for the built-in ADMIN. */
    private List<String> cleanPermissions(List<String> wanted, List<String> customers) {
        if (wanted == null) return new ArrayList<>();
        List<String> clean = wanted.stream().filter(p -> p != null && !p.isBlank()).map(String::trim).distinct().toList();
        if (clean.isEmpty()) return new ArrayList<>();
        List<String> allowed = tenants.defaultsDb().find(Query.query(Criteria.where("id").in(clean)), PermissionDef.class).stream()
                .filter(p -> p.allowedFor(customers)).map(PermissionDef::getId).toList();
        List<String> refused = clean.stream().filter(p -> !allowed.contains(p)).toList();
        if (!refused.isEmpty()) throw new BadRequestException("Permission not available to this role's customers: " + String.join(", ", refused));
        return new ArrayList<>(clean);
    }

    private static String summary(PermissionRole r) {
        return "customers " + r.getCustomers() + ", permissions " + r.getPermissions();
    }
}
