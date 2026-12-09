package com.dearlavion.authentication.access;

import com.dearlavion.authentication.superadmin.PermissionRole;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.Permission;
import com.dearlavion.authentication.user.model.Role;
import com.dearlavion.authentication.user.model.User;
import lombok.RequiredArgsConstructor;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * What a user may do. A user who holds a role gets exactly that role's permission keys, so editing the role changes them live.
 * An account without a role (everything created before roles existed) keeps its legacy access: ADMIN/STAFF get read/modify per
 * their old READ/MODIFY/BOTH/NONE value (none stored = BOTH), a plain USER gets nothing.
 */
@Service
@RequiredArgsConstructor
public class AccessService {

    public static final String READ = "BASIC_READ";
    public static final String UPDATE = "BASIC_UPDATE";
    public static final String DELETE = "BASIC_DELETE";

    /** The built-in names used before, and what replaced each. They can't be used for new permissions. */
    public static final Map<String, List<String>> RENAMED = Map.of(
            "read", List.of(READ),
            "create", List.of(UPDATE),
            "update", List.of(UPDATE),
            "delete", List.of(DELETE),
            "modify", List.of(UPDATE, DELETE));

    private final TenantService tenants;

    /** A role by id, whether or not the customer can still assign it. */
    public PermissionRole findRole(String roleId) {
        if (roleId == null || roleId.isBlank()) return null;
        return tenants.defaultsDb().findById(roleId, PermissionRole.class);
    }

    /** Several roles at once (for list views), keyed by id. */
    public Map<String, PermissionRole> findRoles(Collection<String> roleIds) {
        Map<String, PermissionRole> found = new HashMap<>();
        if (roleIds.isEmpty()) return found;
        tenants.defaultsDb().find(Query.query(Criteria.where("id").in(roleIds)), PermissionRole.class).forEach(r -> found.put(r.getId(), r));
        return found;
    }

    public Set<String> permissionsOf(String customer, User user) {
        return permissionsOf(customer, user, findRole(user.getRoleId()));
    }

    /** {@code role} is the user's role if they hold one and it still exists. */
    public Set<String> permissionsOf(String customer, User user, PermissionRole role) {
        Set<String> keys = new TreeSet<>();
        if (user.getRoleId() != null && role != null) {
            if (role.getPermissions() == null) return keys;
            if (role.getPermissions().contains(PermissionDef.ALL)) {
                tenants.defaultsDb().find(Query.query(Criteria.where("customers").in(PermissionDef.ALL, customer)), PermissionDef.class)
                        .forEach(p -> keys.add(p.getId()));
            } else {
                keys.addAll(role.getPermissions());
            }
            return keys;
        }
        Role profile = user.getActiveProfile();
        if (profile == Role.ADMIN || profile == Role.STAFF) {
            Permission legacy = user.effectivePermission();
            if (legacy.canRead()) keys.add(READ);
            if (legacy.canModify()) keys.addAll(Set.of(UPDATE, DELETE));
        }
        return keys;
    }

    /** The permission an /admin request needs: by HTTP method, GET/HEAD read, DELETE delete, anything else (POST, PUT, PATCH) update. */
    public static String requiredFor(String method) {
        return switch (method.toUpperCase()) {
            case "GET", "HEAD" -> READ;
            case "DELETE" -> DELETE;
            default -> UPDATE;
        };
    }

    /** The old READ/MODIFY/BOTH/NONE view of a key set, kept in /auth/verify for consumers that already read it: any write permission counts as modify. */
    public static Permission legacyPermission(Set<String> keys) {
        boolean read = keys.contains(READ);
        boolean modify = keys.contains(UPDATE) || keys.contains(DELETE);
        return read && modify ? Permission.BOTH : read ? Permission.READ : modify ? Permission.MODIFY : Permission.NONE;
    }
}
