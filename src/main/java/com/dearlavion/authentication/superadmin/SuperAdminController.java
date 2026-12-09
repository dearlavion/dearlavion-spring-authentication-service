package com.dearlavion.authentication.superadmin;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.auth.PasswordResetService;
import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.UserService;
import com.dearlavion.authentication.user.model.AccountType;
import com.dearlavion.authentication.user.model.User;
import com.dearlavion.authentication.user.request.UserVoRequest;
import com.dearlavion.authentication.user.response.UserPage;
import com.dearlavion.authentication.user.response.UserView;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Cross-project management for the security dashboard. Every route is behind {@link SuperAdminAuthFilter}. Unlike
 * /admin/users, the tenant is a path variable here: the superadmin's own token is scoped to the security tenant, and
 * the whole point is to act on the others (always checked against the known projects by TenantService).
 */
@RestController
@RequestMapping("/superadmin")
@RequiredArgsConstructor
public class SuperAdminController {

    private static final int MAX_PAGE_SIZE = 100;

    public record CustomerSummary(String customer, String description, boolean enabled, long admins, long users,
                                  int sessionTokenTimeout, int verificationTokenTimeout, boolean configured,
                                  String defaultUserRole) {}
    /** {@code name} is only read when adding; the timeouts are in minutes. */
    public record CustomerRequest(String name, String description, Integer sessionTokenTimeout, Integer verificationTokenTimeout,
                                  String defaultUserRole) {}
    public record ProjectUser(String customer, UserView user) {}
    public record ProjectUserPage(List<ProjectUser> items, long total, int page, int size) {}
    public record CreateUserRequest(String username, String email, String password, String firstname, String lastname, String roleId) {}
    public record AssignRoleRequest(String roleId) {}

    private static final Pattern USERNAME = Pattern.compile("^[a-zA-Z0-9_.-]{3,40}$");

    private final UserService userService;
    private final TenantService tenants;
    private final AuditLog audit;
    private final AccessService access;
    private final PasswordResetService passwordReset;

    @GetMapping("/customers")
    public List<CustomerSummary> customers() {
        return tenants.projects().stream().map(this::summary).toList();
    }

    @PostMapping("/customers")
    public CustomerSummary addCustomer(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                       @RequestBody CustomerRequest body) {
        if (body == null) throw new BadRequestException("Nothing to create");
        String customer = tenants.addCustomer(body.name(), body.description(), body.sessionTokenTimeout(), body.verificationTokenTimeout(),
                body.defaultUserRole());
        audit.record(actor.username(), "CUSTOMER_CREATE", customer, customer, null, "created");
        return summary(customer);
    }

    /** The description, the two timeouts and the default user role can be edited. */
    @PatchMapping("/customers/{customer}")
    public CustomerSummary updateCustomer(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                          @PathVariable String customer, @RequestBody CustomerRequest body) {
        tenants.assertCustomer(customer);
        if (tenants.isSecurityTenant(customer)) throw new BadRequestException("Not a customer");
        if (body == null) throw new BadRequestException("Nothing to update");
        String before = describe(customer);
        tenants.updateCustomer(customer, body.description(), body.sessionTokenTimeout(), body.verificationTokenTimeout(),
                body.defaultUserRole());
        audit.record(actor.username(), "CUSTOMER_UPDATE", customer, customer, before, describe(customer));
        return summary(customer);
    }

    private String describe(String customer) {
        var found = tenants.customer(customer);
        return "session token " + tenants.sessionLength(customer).toMinutes() + "min, verification token "
                + tenants.verificationLength(customer).toMinutes() + "min, default user role " + tenants.defaultUserRole(customer)
                + ", description " + (found.getDescription() == null ? "(none)" : found.getDescription());
    }

    /**
     * Switches a project's authentication on or off. While off, sign-in, sign-up, token refresh, /auth/verify and the
     * project's admin routes all answer 403 (or an invalid-token 401 for verify); this API still works on it.
     */
    @PatchMapping("/customers/{customer}/enabled")
    public CustomerSummary setEnabled(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                     @PathVariable String customer, @RequestBody Map<String, Boolean> body) {
        tenants.assertCustomer(customer);
        if (tenants.isSecurityTenant(customer)) throw new BadRequestException("The security tenant can't be switched off");
        if (body == null || body.get("enabled") == null) throw new BadRequestException("enabled is required");
        boolean enabled = body.get("enabled");
        boolean before = tenants.isEnabled(customer);
        tenants.setEnabled(customer, enabled);
        audit.record(actor.username(), enabled ? "PROJECT_ENABLE" : "PROJECT_DISABLE", customer, customer,
                before ? "enabled" : "disabled", enabled ? "enabled" : "disabled");
        return summary(customer);
    }

    private CustomerSummary summary(String customer) {
        var stored = tenants.customer(customer);
        long admins = userService.count(customer, true);
        long users = userService.count(customer, false);
        tenants.saveCounts(customer, admins, users);
        return new CustomerSummary(customer, stored.getDescription(), tenants.isEnabled(customer), admins, users,
                (int) tenants.sessionLength(customer).toMinutes(), (int) tenants.verificationLength(customer).toMinutes(),
                tenants.isConfigured(customer), tenants.defaultUserRole(customer));
    }

    /** {@code role} is ADMIN (ADMIN and STAFF together) or USER; omitted means everyone. */
    @GetMapping("/projects/{customer}/users")
    public UserPage users(@PathVariable String customer,
                          @RequestParam(required = false) String role,
                          @RequestParam(required = false) String q,
                          @RequestParam(defaultValue = "0") int page,
                          @RequestParam(defaultValue = "20") int size) {
        tenants.assertCustomer(customer);
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int pageIndex = Math.max(0, page);
        Boolean admin = adminFilter(role);
        List<UserView> items = userService.toViews(customer, userService.search(customer, admin, q, pageIndex, pageSize));
        return new UserPage(items, userService.countMatching(customer, admin, q), pageIndex, pageSize);
    }

    /**
     * Users across projects (or one, with {@code customer}), ordered by project then username. Each project is its own
     * database, so the page is cut from per-project counts: only the projects the page actually touches are read.
     */
    @GetMapping("/projects/{customer}/users/{username}")
    public UserView user(@PathVariable String customer, @PathVariable String username) {
        tenants.assertCustomer(customer);
        return userService.toView(customer, userService.loadByUsernameOrThrow(customer, username));
    }

    @GetMapping("/users")
    public ProjectUserPage allUsers(@RequestParam(required = false) String customer,
                                    @RequestParam(required = false) String role,
                                    @RequestParam(required = false) String q,
                                    @RequestParam(defaultValue = "0") int page,
                                    @RequestParam(defaultValue = "20") int size) {
        List<String> projects;
        if (customer == null || customer.isBlank()) {
            projects = tenants.projects();
        } else {
            tenants.assertCustomer(customer);
            if (tenants.isSecurityTenant(customer)) throw new BadRequestException("Not a customer");
            projects = List.of(customer);
        }
        int pageSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        int pageIndex = Math.max(0, page);
        Boolean admin = adminFilter(role);

        long total = 0;
        long[] counts = new long[projects.size()];
        for (int i = 0; i < counts.length; i++) {
            counts[i] = userService.countMatching(projects.get(i), admin, q);
            total += counts[i];
        }
        List<ProjectUser> items = new ArrayList<>();
        for (ProjectPaging.Segment s : ProjectPaging.plan(projects, counts, pageIndex, pageSize)) {
            List<UserView> views = userService.toViews(s.project(), userService.search(s.project(), admin, q, s.skip(), s.take()));
            views.forEach(v -> items.add(new ProjectUser(s.project(), v)));
        }
        return new ProjectUserPage(items, total, pageIndex, pageSize);
    }

    /** Every administrator, ordered by customer then username; {@code customer} narrows it to one. */
    @GetMapping("/administrators")
    public List<ProjectUser> administrators(@RequestParam(required = false) String customer, @RequestParam(required = false) String q) {
        List<String> projects;
        if (customer == null || customer.isBlank()) {
            projects = tenants.projects();
        } else {
            tenants.assertCustomer(customer);
            if (tenants.isSecurityTenant(customer)) throw new BadRequestException("Not a customer");
            projects = List.of(customer);
        }
        List<ProjectUser> admins = new ArrayList<>();
        for (String project : projects) {
            userService.toViews(project, userService.search(project, true, q, 0, MAX_PAGE_SIZE))
                    .forEach(v -> admins.add(new ProjectUser(project, v)));
        }
        return admins;
    }

    /**
     * Creates an account with a role. Without a password it starts inactive and the user is emailed a link to choose one, which
     * activates it; with one (older clients) it can sign in straight away.
     */
    @PostMapping("/projects/{customer}/users")
    public UserView create(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                           @PathVariable String customer, @RequestBody CreateUserRequest body) {
        tenants.assertCustomer(customer);
        if (tenants.isSecurityTenant(customer)) throw new BadRequestException("Create users in a customer, not in the security tenant");
        if (body == null) throw new BadRequestException("Nothing to create");
        String username = body.username() == null ? "" : body.username().trim().toLowerCase();
        String email = body.email() == null ? "" : body.email().trim().toLowerCase();
        if (!USERNAME.matcher(username).matches()) throw new BadRequestException("Username must be 3-40 letters, numbers, dots, dashes or underscores");
        if (!email.contains("@")) throw new BadRequestException("A valid email is required");
        boolean invite = body.password() == null || body.password().isBlank();
        if (!invite && body.password().length() < 8) throw new BadRequestException("Password must be at least 8 characters");
        Role role = roleOrThrow(customer, body.roleId());

        UserVoRequest vo = new UserVoRequest(username, body.firstname(), body.lastname(), email, null, invite ? null : body.password(), null, role.getId(), null);
        User created = userService.createAsSuperadmin(customer, vo, role);
        audit.record(actor.username(), "CREATE", customer, username, null, role.getId());
        if (invite) passwordReset.invite(customer, created);
        return userService.toView(customer, created);
    }

    /** Sends a new invitation to a user who hasn't chosen a password yet (the last one expired, or never arrived). */
    @PostMapping("/projects/{customer}/users/{username}/invite")
    public UserView resendInvite(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                 @PathVariable String customer, @PathVariable String username) {
        tenants.assertCustomer(customer);
        User target = userService.loadByUsernameOrThrow(customer, username);
        if (target.getPassword() != null || target.isActive() || target.getType() != com.dearlavion.authentication.user.model.AuthType.SIMPLE) {
            throw new BadRequestException("This user isn't waiting for an invitation");
        }
        passwordReset.invite(customer, target);
        audit.record(actor.username(), "INVITE", customer, username, null, "invitation sent");
        return userService.toView(customer, target);
    }

    /** Makes a normal user an administrator by giving them an admin role (one that links BASIC_* permissions). */
    @PatchMapping("/projects/{customer}/users/{username}/promote")
    public UserView promote(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                            @PathVariable String customer, @PathVariable String username, @RequestBody AssignRoleRequest body) {
        tenants.assertCustomer(customer);
        if (tenants.isSecurityTenant(customer)) throw new BadRequestException("Not a customer");
        User target = userService.loadByUsernameOrThrow(customer, username);
        if (access.accountType(target) != AccountType.USER) throw new BadRequestException("Only a normal user can be promoted; change an administrator's role instead");
        Role role = roleOrThrow(customer, body == null ? null : body.roleId());
        if (role.accountType() != AccountType.ADMIN) throw new BadRequestException("Choose an admin role: one that links BASIC_* permissions");
        String before = describe(customer, target);
        User saved = userService.assignRole(customer, username, role);
        audit.record(actor.username(), "PROMOTE", customer, username, before, describe(customer, saved));
        return userService.toView(customer, saved);
    }

    /** Turns an administrator back into a normal user (the built-in USER role). */
    @PatchMapping("/projects/{customer}/users/{username}/demote")
    public UserView demote(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                           @PathVariable String customer, @PathVariable String username) {
        tenants.assertCustomer(customer);
        if (tenants.isSecurityTenant(customer)) throw new BadRequestException("Not a customer");
        User target = userService.loadByUsernameOrThrow(customer, username);
        if (access.accountType(target) != AccountType.ADMIN) throw new BadRequestException("Not an administrator");
        Role role = roleOrThrow(customer, Role.USER);
        String before = describe(customer, target);
        User saved = userService.assignRole(customer, username, role);
        audit.record(actor.username(), "DEMOTE", customer, username, before, describe(customer, saved));
        return userService.toView(customer, saved);
    }

    /** Gives an existing account another role. Their access follows the role from then on. */
    @PatchMapping("/projects/{customer}/users/{username}/role")
    public UserView assignRole(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                               @PathVariable String customer, @PathVariable String username, @RequestBody AssignRoleRequest body) {
        tenants.assertCustomer(customer);
        User target = userService.loadByUsernameOrThrow(customer, username);
        if (Role.SUPERADMIN.equals(target.getRole())) throw new BadRequestException("Superadmin accounts can't be changed here");
        Role role = roleOrThrow(customer, body == null ? null : body.roleId());
        String before = describe(customer, target);
        User saved = userService.assignRole(customer, username, role);
        audit.record(actor.username(), "ROLE_ASSIGN", customer, username, before, describe(customer, saved));
        return userService.toView(customer, saved);
    }

    private Role roleOrThrow(String customer, String roleId) {
        if (roleId == null || roleId.isBlank()) throw new BadRequestException("Choose a role");
        Role role = access.findRole(roleId);
        if (role == null || !role.availableTo(customer)) throw new BadRequestException("That role isn't available to " + customer);
        return role;
    }

    @PatchMapping("/projects/{customer}/users/{username}/active")
    public UserView setActive(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                              @PathVariable String customer, @PathVariable String username, @RequestBody Map<String, Boolean> body) {
        tenants.assertCustomer(customer);
        User target = userService.loadByUsernameOrThrow(customer, username);
        if (Role.SUPERADMIN.equals(target.getRole())) throw new BadRequestException("Superadmin accounts can't be changed here");
        boolean active = Boolean.TRUE.equals(body.get("active"));
        User saved = userService.setActive(customer, username, active);
        audit.record(actor.username(), active ? "ACTIVATE" : "DEACTIVATE", customer, username, String.valueOf(target.isActive()), String.valueOf(active));
        return userService.toView(customer, saved);
    }

    @PatchMapping("/projects/{customer}/users/{username}/permissions")
    public UserView setPermissions(@RequestAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE) SuperAdminRequestUser actor,
                                   @PathVariable String customer, @PathVariable String username, @RequestBody Map<String, List<String>> body) {
        tenants.assertCustomer(customer);
        User target = userService.loadByUsernameOrThrow(customer, username);
        if (Role.SUPERADMIN.equals(target.getRole())) throw new BadRequestException("Superadmin accounts can't be changed here");
        String before = String.valueOf(target.getPermissions());
        User saved = userService.setPermissions(customer, username, body == null ? null : body.get("permissions"));
        audit.record(actor.username(), "PERMISSIONS_SET", customer, username, before, String.valueOf(saved.getPermissions()));
        return userService.toView(customer, saved);
    }

    @GetMapping("/audit")
    public List<AuditEntry> audit(@RequestParam(defaultValue = "50") int limit) {
        int n = Math.max(1, Math.min(limit, AuditLog.KEEP));
        return tenants.db(tenants.securityTenant()).find(Query.query(new Criteria())
                .with(Sort.by(Sort.Direction.DESC, "at")).limit(n), AuditEntry.class);
    }

    /** ADMIN means administrators, USER everyone else; omitted means everyone. */
    private static Boolean adminFilter(String role) {
        if (role == null || role.isBlank()) return null;
        return switch (role.trim().toUpperCase()) {
            case "ADMIN" -> true;
            case "USER" -> false;
            default -> throw new BadRequestException("role must be ADMIN or USER");
        };
    }

    private String describe(String customer, User u) {
        return (u.isActive() ? "active" : "inactive") + "/" + u.getRole();
    }
}
