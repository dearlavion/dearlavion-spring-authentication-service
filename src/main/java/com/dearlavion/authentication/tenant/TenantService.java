package com.dearlavion.authentication.tenant;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.access.PermissionDef;
import com.dearlavion.authentication.common.exception.BadRequestException;
import com.dearlavion.authentication.common.exception.ConflictException;
import com.dearlavion.authentication.common.exception.ForbiddenException;
import com.dearlavion.authentication.session.RefreshToken;
import com.dearlavion.authentication.superadmin.Role;
import com.dearlavion.authentication.user.model.AccountType;
import com.dearlavion.authentication.superadmin.SuperAdminAuthFilter;
import com.dearlavion.authentication.user.model.User;
import com.mongodb.client.MongoClient;
import org.bson.conversions.Bson;
import org.springframework.data.mongodb.core.SimpleMongoClientDatabaseFactory;
import org.springframework.data.mongodb.core.convert.DefaultDbRefResolver;
import org.springframework.data.mongodb.core.convert.DefaultMongoTypeMapper;
import org.springframework.data.mongodb.core.convert.MappingMongoConverter;
import org.springframework.data.mongodb.core.convert.MongoCustomConversions;
import org.springframework.data.mongodb.core.mapping.MongoMappingContext;
import org.springframework.data.util.TypeInformation;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.Sort;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.data.mongodb.core.index.Index;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
import org.springframework.data.mongodb.core.query.Update;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Resolves the per-customer {@link MongoTemplate}. Each customer's users live in an isolated
 * `authentication-<customer>` database on the same cluster. Deliberately NOT a MongoRepository —
 * repositories are bound to a single collection/database at bean-creation time, which can't
 * express "the database name is only known once the request's X-Customer header/JWT claim
 * arrives" — so all User CRUD in this service goes through {@code MongoTemplate} instances handed
 * out by this class instead. Templates (and their one-time unique-index setup) are cached per
 * customer so repeat requests don't redo either.
 */
@Service
public class TenantService {

    private final MongoClient mongoClient;
    /** The CUSTOMERS setting; projects added from the dashboard come on top of it. */
    private final Set<String> configuredCustomers;
    private final String securityTenant;
    private final ConcurrentMap<String, MongoTemplate> templates = new ConcurrentHashMap<>();

    /** A project's on/off flag, remembered briefly so the check doesn't read the security database on every call. */
    private record Flag(boolean enabled, long checkedAtMillis) {}

    /** Built in to every deployment: they gate /admin/** by request type (GET read, POST/PUT/PATCH update, DELETE delete). {name, description}. */
    private static final String[][] BUILT_IN_PERMISSIONS = {
            {AccessService.READ, "Read access"},
            {AccessService.UPDATE, "Create and change access"},
            {AccessService.DELETE, "Delete access"},
    };

    /** The roles every deployment has; they can't be changed or deleted. {name, description, permissions}. Open to ALL customers. */
    private static final Object[][] BUILT_IN_ROLES = {
            {Role.ADMIN, "Admin", List.of(PermissionDef.ALL)},
            {Role.USER, "basic user", List.of(AccessService.READ)},
    };

    private static final long FLAG_TTL_MILLIS = 5_000;
    private static final Pattern CUSTOMER_NAME = Pattern.compile("^[a-z][a-z0-9-]{1,22}$");
    private static final Set<String> RESERVED_NAMES = Set.of("all", "defaults");
    private static final int MAX_SESSION_TOKEN_TIMEOUT = 43_200; // 30 days, in minutes
    private static final int MAX_VERIFICATION_TOKEN_TIMEOUT = 10_080; // 7 days, in minutes
    private record StoredCustomers(Set<String> names, long checkedAtMillis) {}
    private volatile StoredCustomers stored;
    private final ConcurrentMap<String, Flag> flags = new ConcurrentHashMap<>();

    public TenantService(MongoClient mongoClient, @Value("${app.customers}") String customersCsv,
                         @Value("${app.security-tenant}") String securityTenant) {
        this.mongoClient = mongoClient;
        this.securityTenant = securityTenant;
        this.configuredCustomers = Arrays.stream(customersCsv.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
    }

    /** The tenant that holds superadmin accounts; the only one allowed to carry the SUPERADMIN role. */
    public String securityTenant() {
        return securityTenant;
    }

    public boolean isSecurityTenant(String customer) {
        return securityTenant.equals(customer);
    }

    /** The customers that are real projects: everything but the security tenant, sorted. */
    public List<String> projects() {
        return customers().stream().filter(c -> !isSecurityTenant(c)).toList();
    }

    /** Every tenant this instance serves, sorted: the CUSTOMERS setting plus the customers added from the dashboard. */
    public List<String> customers() {
        Set<String> all = new HashSet<>(configuredCustomers);
        all.addAll(storedCustomers());
        return all.stream().sorted().toList();
    }

    /** Whether the customer is listed in the CUSTOMERS setting. */
    public boolean isConfigured(String customer) {
        return configuredCustomers.contains(customer);
    }

    /** The ids in the customers collection, remembered briefly like the on/off flags. */
    private Set<String> storedCustomers() {
        long now = System.currentTimeMillis();
        StoredCustomers cached = stored;
        if (cached != null && now - cached.checkedAtMillis() < FLAG_TTL_MILLIS) return cached.names();
        Set<String> names = template(securityTenant).findAll(Customer.class).stream().map(Customer::getId).collect(Collectors.toSet());
        stored = new StoredCustomers(names, now);
        return names;
    }

    /**
     * A project's document. One listed in CUSTOMERS that has none yet gets it here, with authentication on (it is already in
     * use) unless it had been switched off in the old {@code project_settings} collection.
     */
    public Customer customer(String name) {
        MongoTemplate db = template(securityTenant);
        Customer found = db.findById(name, Customer.class);
        if (found != null) return found;
        assertCustomer(name);
        org.bson.Document old = db.findById(name, org.bson.Document.class, "project_settings");
        boolean on = old == null || old.getBoolean("enabled", true);
        try {
            return db.insert(new Customer(name, null, 0, 0, on, Customer.DEFAULT_SESSION_TOKEN_TIMEOUT,
                    Customer.DEFAULT_VERIFICATION_TOKEN_TIMEOUT, Role.USER));
        } catch (DuplicateKeyException e) {
            return db.findById(name, Customer.class);
        }
    }

    /** Adds a customer, with authentication off; its {@code authentication-<name>} database is created on first use. */
    public String addCustomer(String name, String description, Integer sessionTokenTimeout, Integer verificationTokenTimeout,
                              String defaultUserRole) {
        String slug = name == null ? "" : name.trim();
        // Atlas limits database names to 38 bytes, and "authentication-" takes 15.
        if (!CUSTOMER_NAME.matcher(slug).matches() || RESERVED_NAMES.contains(slug)) {
            throw new BadRequestException("Name must be 2-23 lowercase letters, numbers or dashes, starting with a letter");
        }
        if (customers().contains(slug)) throw new ConflictException("A customer named \"" + slug + "\" already exists");
        Customer customer = new Customer(slug, cleanDescription(description), 0, 0, false,
                checkSession(sessionTokenTimeout),
                checkVerification(verificationTokenTimeout),
                blank(defaultUserRole) ? Role.USER : checkDefaultRole(defaultUserRole, slug));
        try {
            template(securityTenant).insert(customer);
        } catch (DuplicateKeyException e) {
            throw new ConflictException("A customer named \"" + slug + "\" already exists");
        }
        stored = null;
        return slug;
    }

    /** Changes the description, the timeouts (minutes, required) and the default user role; a blank role leaves it as it is. */
    public void updateCustomer(String name, String description, Integer sessionTokenTimeout, Integer verificationTokenTimeout,
                               String defaultUserRole) {
        customer(name);
        Update update = new Update();
        if (description != null) update.set("description", cleanDescription(description));
        update.set("sessionTokenTimeout", checkSession(sessionTokenTimeout));
        update.set("verificationTokenTimeout", checkVerification(verificationTokenTimeout));
        if (!blank(defaultUserRole)) update.set("defaultUserRole", checkDefaultRole(defaultUserRole, name));
        if (!update.getUpdateObject().isEmpty()) {
            template(securityTenant).updateFirst(Query.query(Criteria.where("id").is(name)), update, Customer.class);
        }
    }

    public void saveCounts(String name, long admins, long users) {
        template(securityTenant).updateFirst(Query.query(Criteria.where("id").is(name)),
                new Update().set("admins", admins).set("users", users), Customer.class);
    }

    /** The role new sign-ups of this customer get. */
    public String defaultUserRole(String name) {
        String role = customer(name).getDefaultUserRole();
        return blank(role) ? Role.USER : role;
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    /** The role must exist, be open to the customer and not make its holders administrators. */
    private String checkDefaultRole(String roleId, String customer) {
        Role role = template(securityTenant).findById(roleId.trim(), Role.class);
        if (role == null) throw new BadRequestException("Unknown role: " + roleId);
        if (!role.availableTo(customer)) throw new BadRequestException("The role " + roleId + " isn't available to " + customer);
        if (role.accountType() != AccountType.USER) throw new BadRequestException("The default user role can't be an admin role");
        return role.getId();
    }

    /** How long a session of this project lasts. */
    public Duration sessionLength(String name) {
        int minutes = customer(name).getSessionTokenTimeout();
        return Duration.ofMinutes(minutes > 0 ? minutes : Customer.DEFAULT_SESSION_TOKEN_TIMEOUT);
    }

    /** How long an email verification link of this project works. */
    public Duration verificationLength(String name) {
        int minutes = customer(name).getVerificationTokenTimeout();
        return Duration.ofMinutes(minutes > 0 ? minutes : Customer.DEFAULT_VERIFICATION_TOKEN_TIMEOUT);
    }

    /**
     * Customers saved before the timeouts were in minutes have {@code session} (hours): it becomes {@code sessionTokenTimeout},
     * and any customer without a verification timeout gets the default. Safe to run on every start.
     */
    public void migrateCustomerTimeouts() {
        MongoTemplate db = template(securityTenant);
        Query old = Query.query(Criteria.where("session").exists(true));
        for (org.bson.Document doc : db.find(old, org.bson.Document.class, "customers")) {
            Object hours = doc.get("session");
            Update update = new Update().unset("session");
            if (hours instanceof Number n && doc.get("sessionTokenTimeout") == null) {
                update.set("sessionTokenTimeout", n.intValue() * 60);
            }
            db.updateFirst(Query.query(Criteria.where("_id").is(doc.get("_id"))), update, "customers");
        }
        db.updateMulti(Query.query(Criteria.where("verificationTokenTimeout").exists(false)),
                new Update().set("verificationTokenTimeout", Customer.DEFAULT_VERIFICATION_TOKEN_TIMEOUT), "customers");
        db.updateMulti(Query.query(Criteria.where("sessionTokenTimeout").exists(false)),
                new Update().set("sessionTokenTimeout", Customer.DEFAULT_SESSION_TOKEN_TIMEOUT), "customers");
    }

    private static int checkSession(Integer minutes) {
        if (minutes == null) throw new BadRequestException("Session token timeout is required");
        if (minutes < 1 || minutes > MAX_SESSION_TOKEN_TIMEOUT) {
            throw new BadRequestException("Session token timeout must be between 1 and " + MAX_SESSION_TOKEN_TIMEOUT + " minutes");
        }
        return minutes;
    }

    private static int checkVerification(Integer minutes) {
        if (minutes == null) throw new BadRequestException("Verification token timeout is required");
        if (minutes < 1 || minutes > MAX_VERIFICATION_TOKEN_TIMEOUT) {
            throw new BadRequestException("Verification token timeout must be between 1 and " + MAX_VERIFICATION_TOKEN_TIMEOUT + " minutes");
        }
        return minutes;
    }

    private static String cleanDescription(String description) {
        if (description == null || description.isBlank()) return null;
        if (description.trim().length() > 200) throw new BadRequestException("Description must be at most 200 characters");
        return description.trim();
    }

    /** Throw 400 unless the customer is in the allowlist. Returns it for convenient chaining. */
    public String assertCustomer(String customer) {
        if (customer == null || customer.isBlank()
                || !(configuredCustomers.contains(customer) || storedCustomers().contains(customer))) {
            throw new BadRequestException("Unknown customer: " + (customer == null || customer.isBlank() ? "(none)" : customer));
        }
        return customer;
    }

    /**
     * The MongoTemplate bound to a customer's isolated database. Refuses (403) while the project's authentication is switched
     * off, which covers every sign-in, token, lookup and admin path at once since they all read users through here. Requests
     * from a superadmin are exempt (they have to be able to see and re-enable a disabled project), and so is the security
     * tenant itself.
     */
    public MongoTemplate db(String customer) {
        assertCustomer(customer);
        if (!isSecurityTenant(customer) && !isSuperadminRequest() && !isEnabled(customer)) {
            throw new ForbiddenException("Authentication is disabled for this customer");
        }
        return template(customer);
    }

    /** Builds the unique username/email indexes the first time a customer is touched (cached, so at most once per customer). */
    private MongoTemplate template(String customer) {
        return templates.computeIfAbsent(customer, c -> {
            MongoTemplate template = newTemplate("authentication-" + c);
            template.indexOps(User.class).ensureIndex(new Index().on("username", Sort.Direction.ASC).unique());
            template.indexOps(User.class).ensureIndex(new Index().on("email", Sort.Direction.ASC).unique());
            if (isSecurityTenant(c)) {
                seedBuiltInPermissions(template);
                seedBuiltInRoles(template);
            }
            // Refresh tokens: looked up by hash, purged by Mongo once expired.
            template.indexOps(RefreshToken.class).ensureIndex(new Index().on("tokenHash", Sort.Direction.ASC).unique());
            template.indexOps(RefreshToken.class).ensureIndex(new Index().on("expiresAt", Sort.Direction.ASC).expire(0));
            return template;
        });
    }

    /** A MongoTemplate with Spring's defaults, except that permission, role and customer documents get no {@code _class} field. */
    private MongoTemplate newTemplate(String database) {
        var factory = new SimpleMongoClientDatabaseFactory(mongoClient, database);
        var conversions = new MongoCustomConversions(List.of());
        var context = new MongoMappingContext();
        context.setSimpleTypeHolder(conversions.getSimpleTypeHolder());
        context.afterPropertiesSet();
        var converter = new MappingMongoConverter(new DefaultDbRefResolver(factory), context);
        converter.setCustomConversions(conversions);
        converter.setCodecRegistryProvider(factory);
        converter.setTypeMapper(new DefaultMongoTypeMapper(DefaultMongoTypeMapper.DEFAULT_TYPE_KEY, context) {
            @Override
            public void writeType(TypeInformation<?> type, Bson sink) {
                Class<?> written = type.getType();
                if (written != PermissionDef.class && written != Role.class && written != Customer.class) super.writeType(type, sink);
            }
        });
        converter.afterPropertiesSet();
        return new MongoTemplate(factory, converter);
    }

    /** Adds any missing built-in permission. */
    public void seedBuiltInPermissions() {
        seedBuiltInPermissions(defaultsDb());
    }

    private static void seedBuiltInPermissions(MongoTemplate template) {
        for (String[] p : BUILT_IN_PERMISSIONS) {
            if (template.exists(Query.query(Criteria.where("id").is(p[0])), PermissionDef.class)) continue;
            try {
                template.insert(new PermissionDef(p[0], p[1], true, new java.util.ArrayList<>(List.of(PermissionDef.ALL)), "system", Instant.now()));
            } catch (DuplicateKeyException ignored) {
                // Another instance seeded it first.
            }
        }
    }

    /** Adds any missing built-in role. */
    public void seedBuiltInRoles() {
        seedBuiltInRoles(defaultsDb());
    }

    @SuppressWarnings("unchecked")
    private static void seedBuiltInRoles(MongoTemplate template) {
        for (Object[] r : BUILT_IN_ROLES) {
            String name = (String) r[0];
            if (template.exists(Query.query(Criteria.where("id").is(name)), Role.class)) continue;
            try {
                template.insert(new Role(name, (String) r[1], true, new java.util.ArrayList<>(List.of(PermissionDef.ALL)),
                        new java.util.ArrayList<>((List<String>) r[2]), "system", Instant.now()));
            } catch (DuplicateKeyException ignored) {
                // Another instance seeded it first.
            }
        }
    }

    /** A project's database without the on/off check, for service work that has to see every project (startup migrations). */
    public MongoTemplate rawDb(String customer) {
        assertCustomer(customer);
        return template(customer);
    }

    /** The database of default roles and permissions (the security tenant's), exempt from the per-project on/off check. */
    public MongoTemplate defaultsDb() {
        return template(securityTenant);
    }

    private static boolean isSuperadminRequest() {
        RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
        return attributes != null && attributes.getAttribute(SuperAdminAuthFilter.SUPERADMIN_ATTRIBUTE, RequestAttributes.SCOPE_REQUEST) != null;
    }

    /** Whether the project's authentication is on. */
    public boolean isEnabled(String customer) {
        long now = System.currentTimeMillis();
        Flag cached = flags.get(customer);
        if (cached != null && now - cached.checkedAtMillis() < FLAG_TTL_MILLIS) return cached.enabled();
        boolean enabled = customer(customer).isAuthentication();
        flags.put(customer, new Flag(enabled, now));
        return enabled;
    }

    /** Switches a project's authentication on or off. Takes effect at once on this instance; another instance picks it up within a few seconds. */
    public void setEnabled(String customer, boolean enabled) {
        customer(customer);
        template(securityTenant).updateFirst(Query.query(Criteria.where("id").is(customer)),
                Update.update("authentication", enabled), Customer.class);
        flags.put(customer, new Flag(enabled, System.currentTimeMillis()));
    }
}
