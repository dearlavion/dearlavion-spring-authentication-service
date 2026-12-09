package com.dearlavion.authentication.access;

import com.dearlavion.authentication.superadmin.Role;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.Permission;
import com.dearlavion.authentication.user.model.AccountType;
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
 * What a user may do: the permissions of the role they hold (so editing the role changes them live) plus the ones on the user
 * themselves, which start as BASIC_READ.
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
    public Role findRole(String roleId) {
        if (roleId == null || roleId.isBlank()) return null;
        return tenants.defaultsDb().findById(roleId, Role.class);
    }

    /** Several roles at once (for list views), keyed by id. */
    public Map<String, Role> findRoles(Collection<String> roleIds) {
        Map<String, Role> found = new HashMap<>();
        if (roleIds.isEmpty()) return found;
        tenants.defaultsDb().find(Query.query(Criteria.where("id").in(roleIds)), Role.class).forEach(r -> found.put(r.getId(), r));
        return found;
    }

    public Set<String> permissionsOf(String customer, User user) {
        return permissionsOf(customer, user, findRole(user.getRole()));
    }

    /**
     * What the user may do: the permissions of their role, narrowed to the ones set on the user if any. {@code role} is the user's
     * role document, null if it has none or no longer exists (then nothing).
     */
    public Set<String> permissionsOf(String customer, User user, Role role) {
        Set<String> keys = permissionsOfRole(customer, role);
        if (user.getPermissions() != null) keys.retainAll(user.getPermissions());
        return keys;
    }

    /** Everything a role gives a customer's user: {@code ALL} means every permission open to that customer. */
    public Set<String> permissionsOfRole(String customer, Role role) {
        Set<String> keys = new TreeSet<>();
        if (role == null || role.getPermissions() == null) return keys;
        if (role.getPermissions().contains(PermissionDef.ALL)) {
            tenants.defaultsDb().find(Query.query(Criteria.where("customers").in(PermissionDef.ALL, customer)), PermissionDef.class)
                    .forEach(p -> keys.add(p.getId()));
        } else {
            keys.addAll(role.getPermissions());
        }
        return keys;
    }

    /** What the user's role makes them: SUPERADMIN, an administrator (an admin role) or a normal user. Not stored. */
    public AccountType accountType(User user) {
        return Role.typeOf(user.getRole(), findRole(user.getRole()));
    }

    /** The ids of every role that makes its holders administrators. */
    public List<String> adminRoleIds() {
        return tenants.defaultsDb().findAll(Role.class).stream()
                .filter(r -> r.accountType() == AccountType.ADMIN).map(Role::getId).toList();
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
