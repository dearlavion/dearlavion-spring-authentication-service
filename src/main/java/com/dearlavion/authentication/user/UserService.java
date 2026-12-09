package com.dearlavion.authentication.user;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.common.exception.ConflictException;
import com.dearlavion.authentication.common.exception.NotFoundException;
import com.dearlavion.authentication.common.exception.UnauthorizedException;
import com.dearlavion.authentication.session.RefreshToken;
import com.dearlavion.authentication.superadmin.Role;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.AuthType;
import com.dearlavion.authentication.user.model.User;
import com.dearlavion.authentication.user.request.UserVoRequest;
import com.dearlavion.authentication.user.response.UserView;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Every lookup/write is scoped to a customer's own database, resolved via TenantService. */
@Service
@RequiredArgsConstructor
public class UserService {

    private final TenantService tenants;
    private final UserMapper mapper;
    private final PasswordEncoder passwordEncoder;
    private final AccessService access;

    public User findByUsername(String customer, String username) {
        MongoTemplate db = tenants.db(customer);
        return db.findOne(Query.query(Criteria.where("username").is(username)), User.class);
    }

    public User findByEmail(String customer, String email) {
        MongoTemplate db = tenants.db(customer);
        return db.findOne(Query.query(Criteria.where("email").is(email)), User.class);
    }

    public User loadByUsernameOrThrow(String customer, String username) {
        User user = findByUsername(customer, username);
        if (user == null) throw new NotFoundException("User not found");
        return user;
    }

    public User registerUser(String customer, UserVoRequest vo, AuthType type) {
        MongoTemplate db = tenants.db(customer);
        // No role asked for (sign-ups, admin-created users): the customer's default user role.
        User user = mapper.toEntity(vo.role() == null ? vo.withRole(tenants.defaultUserRole(customer)) : vo, type);
        try {
            return db.insert(user);
        } catch (DuplicateKeyException e) {
            throw new ConflictException("User already exists");
        }
    }

    public User updateUser(String customer, String username, UserVoRequest u) {
        User user = loadByUsernameOrThrow(customer, username);
        mapper.applyPatch(user, u);
        return tenants.db(customer).save(user);
    }

    public void updatePassword(String customer, String username, String newPassword) {
        User user = loadByUsernameOrThrow(customer, username);
        user.setPassword(passwordEncoder.encode(newPassword));
        tenants.db(customer).save(user);
    }

    /**
     * Sets a new password only if it hasn't changed since {@code user} was read (so a reset link can't be used twice), then
     * ends the user's cookie sessions. Returns false if it had changed.
     */
    public boolean replacePassword(String customer, User user, String newPassword) {
        MongoTemplate db = tenants.db(customer);
        long changed = db.updateFirst(
                Query.query(Criteria.where("id").is(user.getId()).and("password").is(user.getPassword())),
                new Update().set("password", passwordEncoder.encode(newPassword)), User.class).getModifiedCount();
        if (changed == 0) return false;
        db.updateMulti(Query.query(Criteria.where("userId").is(user.getId()).and("revokedAt").is(null)),
                new Update().set("revokedAt", Instant.now()), RefreshToken.class);
        return true;
    }

    /** Every user for a tenant — admin's Users list fetches once and filters/paginates
     * client-side, same convention as the store-engine admin lists. */
    public List<User> listUsers(String customer) {
        return tenants.db(customer).findAll(User.class);
    }

    /** Soft delete/restore — false blocks login (see SimpleAuthStrategy's active check) without
     * touching the document, so nothing elsewhere that references this user by id breaks. */
    public User setActive(String customer, String username, boolean active) {
        User user = loadByUsernameOrThrow(customer, username);
        user.setActive(active);
        return tenants.db(customer).save(user);
    }

    /** Narrows the user to some of their role's permissions. At least one; each must be one the role gives. */
    public User setPermissions(String customer, String username, List<String> wanted) {
        List<String> clean = wanted == null ? List.of() : wanted.stream().filter(p -> p != null && !p.isBlank()).map(String::trim).distinct().toList();
        if (clean.isEmpty()) throw new BadRequestException("Choose at least one permission");
        User user = loadByUsernameOrThrow(customer, username);
        java.util.Set<String> given = access.permissionsOfRole(customer, access.findRole(user.getRole()));
        List<String> refused = clean.stream().filter(p -> !given.contains(p)).toList();
        if (!refused.isEmpty()) throw new BadRequestException("Not given by the role " + user.getRole() + ": " + String.join(", ", refused));
        user.setPermissions(new java.util.ArrayList<>(clean));
        return tenants.db(customer).save(user);
    }

    /** Throws 401 unless the account is active. */
    public void assertCanSignIn(User user) {
        if (!user.isActive()) throw new UnauthorizedException("Account is deactivated");
    }

    public boolean canSignIn(User user) {
        return user != null && user.isActive();
    }

    /**
     * An account created by a superadmin with a role; it can sign in at once.
     */
    public User createAsSuperadmin(String customer, UserVoRequest vo, Role role) {
        MongoTemplate db = tenants.db(customer);
        User user = mapper.toEntity(vo.withRole(role.getId()), AuthType.SIMPLE);
        // POST /auth/register never stores names (see UserMapper.toEntity); here the superadmin typed them, so keep them.
        if (vo.firstname() != null && !vo.firstname().isBlank()) user.setFirstname(vo.firstname().trim());
        if (vo.lastname() != null && !vo.lastname().isBlank()) user.setLastname(vo.lastname().trim());
        applyRole(user, role);
        // No password given: the account waits for them to choose one from the emailed invitation, which activates it.
        if (user.getPassword() == null) user.setActive(false);
        try {
            return db.insert(user);
        } catch (DuplicateKeyException e) {
            throw new ConflictException("A user with this username or email already exists");
        }
    }

    /** Gives the user a role: their access follows it from then on. */
    public User assignRole(String customer, String username, Role role) {
        User user = loadByUsernameOrThrow(customer, username);
        applyRole(user, role);
        return tenants.db(customer).save(user);
    }

    private static void applyRole(User user, Role role) {
        user.setRole(role.getId());
        user.setPermissions(null); // a new role starts with everything it gives
    }

    public long countWithRole(String customer, String roleId) {
        return tenants.db(customer).count(Query.query(Criteria.where("role").is(roleId)), User.class);
    }

    /** A role was renamed: its holders keep it. */
    public void renameRole(String customer, String from, String to) {
        tenants.db(customer).updateMulti(Query.query(Criteria.where("role").is(from)), new Update().set("role", to), User.class);
    }

    /** {@code admin}: true = only administrators (holders of an admin role), false = everyone else, null = all. */
    private static Criteria matching(List<String> adminRoleIds, Boolean admin, String q) {
        List<Criteria> all = new ArrayList<>();
        if (admin != null) all.add(admin ? Criteria.where("role").in(adminRoleIds) : Criteria.where("role").nin(adminRoleIds));
        if (q != null && !q.isBlank()) {
            String pattern = ".*" + Pattern.quote(q.trim()) + ".*";
            all.add(new Criteria().orOperator(
                    Criteria.where("username").regex(pattern, "i"),
                    Criteria.where("email").regex(pattern, "i"),
                    Criteria.where("firstname").regex(pattern, "i"),
                    Criteria.where("lastname").regex(pattern, "i")));
        }
        return all.isEmpty() ? new Criteria() : new Criteria().andOperator(all);
    }

    public long count(String customer, Boolean admin) {
        return tenants.db(customer).count(Query.query(matching(access.adminRoleIds(), admin, null)), User.class);
    }

    /** Filtered, paged list for the superadmin dashboard, ordered by username. */
    public List<User> search(String customer, Boolean admin, String q, int page, int size) {
        return search(customer, admin, q, (long) page * size, size);
    }

    /** Same, from an arbitrary offset; the cross-project list pages through several tenants with it. */
    public List<User> search(String customer, Boolean admin, String q, long skip, int limit) {
        Query query = Query.query(matching(access.adminRoleIds(), admin, q)).with(Sort.by("username")).skip(skip).limit(limit);
        return tenants.db(customer).find(query, User.class);
    }

    public long countMatching(String customer, Boolean admin, String q) {
        return tenants.db(customer).count(Query.query(matching(access.adminRoleIds(), admin, q)), User.class);
    }

    public UserView toView(String customer, User user) {
        return toViews(customer, List.of(user)).get(0);
    }

    /** Views with each user's role name and permissions; the roles are read in one go, not per user. */
    public List<UserView> toViews(String customer, List<User> users) {
        List<String> roleIds = users.stream().map(User::getRole).filter(java.util.Objects::nonNull).distinct().toList();
        Map<String, Role> roles = access.findRoles(roleIds);
        return users.stream().map(u -> {
            Role role = u.getRole() == null ? null : roles.get(u.getRole());
            return mapper.toView(u, Role.typeOf(u.getRole(), role), access.permissionsOf(customer, u, role));
        }).toList();
    }
}
