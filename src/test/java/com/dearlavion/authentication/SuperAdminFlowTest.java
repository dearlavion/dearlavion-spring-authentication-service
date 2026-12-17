package com.dearlavion.authentication;

import com.dearlavion.authentication.access.AccessMigration;
import com.dearlavion.authentication.security.JwtTestSecrets;
import com.dearlavion.authentication.tenant.TenantService;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.bson.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Roles, permissions and approvals, against an embedded mongod (no Docker needed): a requested admin can't sign in until a
 * superadmin gives them a role, the role's read/modify permissions are enforced on /admin and follow edits live, default roles
 * are shared by every project, and only a SUPERADMIN of the security tenant reaches /superadmin.
 */
@SpringBootTest(
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "spring.autoconfigure.exclude=",
                "spring.data.mongodb.uri=mongodb://localhost:27017/superadmin-flow-test",
                "de.flapdoodle.mongodb.embedded.version=7.0.14",
                "app.customers=acme,other,security",
                "app.security-tenant=security",
                "app.kafka-enabled=false",
                "app.google-enabled=false",
                "app.provision-secret=test-provision-secret",
                "app.jwt-secret-base64=" + JwtTestSecrets.VALID_TEST_SECRET_BASE64,
                "app.jwt-expires-in-seconds=60",
                "app.jwt-reset-expires-in-seconds=30",
        })
class SuperAdminFlowTest {

    private static final String PASSWORD = "s3cret!pw";

    @Autowired private TestRestTemplate rest;

    @BeforeEach
    void plainHttpClient() {
        rest.getRestTemplate().setRequestFactory(
                new HttpComponentsClientHttpRequestFactory(HttpClients.custom().disableCookieManagement().build()));
    }

    private static String unique(String prefix) {
        return prefix + UUID.randomUUID().toString().substring(0, 8);
    }

    private HttpHeaders headers(String customer, String bearer, boolean provision) {
        HttpHeaders h = new HttpHeaders();
        if (customer != null) h.set("X-Customer", customer);
        if (bearer != null) h.setBearerAuth(bearer);
        if (provision) h.set("X-Provision-Secret", "test-provision-secret");
        return h;
    }

    private ResponseEntity<Map> call(HttpMethod method, String path, String customer, String bearer, Object body) {
        return rest.exchange(path, method, new HttpEntity<>(body, headers(customer, bearer, false)), Map.class);
    }

    /** Status only, for responses whose body may be a list or an error object. */
    private HttpStatus status(HttpMethod method, String path, String customer, String bearer, Object body) {
        return HttpStatus.valueOf(rest.exchange(path, method, new HttpEntity<>(body, headers(customer, bearer, false)), String.class).getStatusCode().value());
    }

    private ResponseEntity<List> callList(String path, String bearer) {
        return rest.exchange(path, HttpMethod.GET, new HttpEntity<>(headers(null, bearer, false)), List.class);
    }

    private void register(String customer, String username, String role, boolean provision) {
        Map<String, Object> body = Map.of("username", username, "email", username + "@" + customer + ".dev",
                "password", PASSWORD, "activeProfile", role);
        ResponseEntity<Map> r = rest.exchange("/auth/register", HttpMethod.POST, new HttpEntity<>(body, headers(customer, null, provision)), Map.class);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    private ResponseEntity<Map> login(String customer, String username) {
        return call(HttpMethod.POST, "/auth/login", customer, null, Map.of("username", username, "password", PASSWORD));
    }

    private String token(String customer, String username) {
        ResponseEntity<Map> r = login(customer, username);
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        return (String) r.getBody().get("token");
    }

    private String superadminToken() {
        String name = unique("root");
        register("security", name, "SUPERADMIN", true);
        return token("security", name);
    }

    private static final String ROLES = "/superadmin/roles";

    private static final String PERMISSIONS = "/superadmin/permissions";

    private ResponseEntity<Map> createPermission(String root, String name, String... projects) {
        return call(HttpMethod.POST, PERMISSIONS, null, root, Map.of("name", name, "customers", List.of(projects)));
    }

    private List<Map> permissions(String root, String query) {
        return (List<Map>) call(HttpMethod.GET, PERMISSIONS + "?size=100" + query, null, root, null).getBody().get("items");
    }

    /** {@code customer} null means a role for ALL. The name is the id. */
    private String createRole(String root, String customer, String name, String type, List<String> permissions) {
        ResponseEntity<Map> r = call(HttpMethod.POST, ROLES, null, root, roleBody(name, customer == null ? "ALL" : customer, permissions));
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(r.getBody()).containsEntry("id", name);
        return name;
    }

    private static Map<String, Object> roleBody(String name, String customer, List<String> permissions) {
        return Map.of("name", name, "customers", List.of(customer), "permissions", permissions);
    }

    private ResponseEntity<Map> updateRole(String root, String id, Map<String, Object> body) {
        return call(HttpMethod.PATCH, ROLES + "/" + id, null, root, body);
    }

    private List<Map> roles(String root, String query) {
        return (List<Map>) call(HttpMethod.GET, ROLES + "?size=100" + query, null, root, null).getBody().get("items");
    }

    private ResponseEntity<Map> promote(String superToken, String customer, String username, String roleId) {
        Map<String, Object> body = roleId == null ? Map.of() : Map.of("roleId", roleId);
        return call(HttpMethod.PATCH, "/superadmin/projects/" + customer + "/users/" + username + "/promote", null, superToken, body);
    }

    private ResponseEntity<Map> demote(String superToken, String customer, String username) {
        return call(HttpMethod.PATCH, "/superadmin/projects/" + customer + "/users/" + username + "/demote", null, superToken, Map.of());
    }

    private ResponseEntity<Map> assign(String superToken, String customer, String username, String roleId) {
        return call(HttpMethod.PATCH, "/superadmin/projects/" + customer + "/users/" + username + "/role", null, superToken, Map.of("roleId", roleId));
    }

    private ResponseEntity<Map> createUser(String root, String customer, String username, String roleId) {
        return call(HttpMethod.POST, "/superadmin/projects/" + customer + "/users", null, root,
                Map.of("username", username, "email", username + "@" + customer + ".dev", "password", PASSWORD, "roleId", roleId));
    }

    @Test
    void aUserCreatedWithoutAPasswordIsInvitedAndCannotSignInYet() {
        String root = superadminToken();
        String name = unique("inv");
        ResponseEntity<Map> created = call(HttpMethod.POST, "/superadmin/projects/acme/users", null, root,
                Map.of("username", name, "email", name + "@acme.dev", "roleId", "USER"));
        assertThat(created.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(created.getBody()).containsEntry("active", false).containsEntry("pending", true);
        assertThat(login("acme", name).getStatusCode()).isNotEqualTo(HttpStatus.OK);

        ResponseEntity<Map> again = call(HttpMethod.POST, "/superadmin/projects/acme/users/" + name + "/invite", null, root, null);
        assertThat(again.getStatusCode()).isEqualTo(HttpStatus.OK);

        // A user who already has a password isn't waiting for an invitation.
        String member = unique("mem");
        assertThat(createUser(root, "acme", member, "USER").getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.POST, "/superadmin/projects/acme/users/" + member + "/invite", null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    private HttpStatus writeStatus(String token) {
        return status(HttpMethod.POST, "/admin/users", null, token,
                Map.of("username", unique("w"), "email", unique("e") + "@x.dev", "password", PASSWORD));
    }

    private HttpStatus readStatus(String token) {
        return status(HttpMethod.GET, "/admin/users", null, token, null);
    }

    @Test
    void aPromotedUserGetsAdminAccessThroughTheRoleAndDemotionTakesItAway() {
        String root = superadminToken();
        String user = unique("ada");
        register("acme", user, "USER", false);

        // A normal user can sign in but is not an administrator.
        String plain = token("acme", user);
        assertThat(readStatus(plain)).isEqualTo(HttpStatus.FORBIDDEN);

        // Promoting needs an admin role: none, an unknown one and a user-type one are all refused.
        assertThat(promote(root, "acme", user, null).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(promote(root, "acme", user, "nope").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(promote(root, "acme", user, "USER").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        String reader = createRole(root, "acme", unique("Reader"), "ADMIN", List.of("BASIC_READ"));
        ResponseEntity<Map> promoted = promote(root, "acme", user, reader);
        assertThat(promoted.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(promoted.getBody()).containsEntry("role", reader).containsEntry("activeProfile", "ADMIN");
        assertThat((List) promoted.getBody().get("permissions")).containsExactly("BASIC_READ");

        String token = token("acme", user);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.FORBIDDEN);
        ResponseEntity<Map> verify = rest.postForEntity("/auth/verify", Map.of("token", token), Map.class);
        assertThat(verify.getBody()).containsEntry("permission", "READ").containsEntry("activeProfile", "ADMIN").containsEntry("role", reader);
        assertThat((List) verify.getBody().get("permissions")).containsExactly("BASIC_READ");

        // Editing the role applies to the same token straight away.
        assertThat(updateRole(root, reader, Map.of("permissions", List.of("BASIC_READ", "BASIC_UPDATE"))).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);

        // An administrator is not promoted again; demoting makes them a normal user.
        assertThat(promote(root, "acme", user, reader).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        ResponseEntity<Map> demoted = demote(root, "acme", user);
        assertThat(demoted.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(demoted.getBody()).containsEntry("role", "USER").containsEntry("activeProfile", "USER");
        assertThat(readStatus(token)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(login("acme", user).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(demote(root, "acme", user).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void aRoleWithOnlyUpdateCanCreateButNotReadAndOneWithNothingCanDoNeither() {
        String root = superadminToken();
        String writerRole = createRole(root, "acme", unique("Writer"), "ADMIN", List.of("BASIC_UPDATE"));
        String emptyRole = createRole(root, "acme", unique("Nobody"), "ADMIN", List.of());
        String writer = unique("max");
        String nobody = unique("nia");
        assertThat(createUser(root, "acme", writer, writerRole).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(createUser(root, "acme", nobody, emptyRole).getStatusCode()).isEqualTo(HttpStatus.OK);

        String writerToken = token("acme", writer);
        assertThat(readStatus(writerToken)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(writeStatus(writerToken)).isEqualTo(HttpStatus.OK);

        String nobodyToken = token("acme", nobody);
        assertThat(readStatus(nobodyToken)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(writeStatus(nobodyToken)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(rest.postForEntity("/auth/verify", Map.of("token", nobodyToken), Map.class).getBody()).containsEntry("permission", "NONE");
    }

    @Test
    void theAdminAreaChecksThePermissionThatMatchesTheRequestType() {
        String root = superadminToken();
        String updater = unique("upe");
        String deleter = unique("dee");
        String reader = unique("rea");
        assertThat(createUser(root, "acme", updater, createRole(root, "acme", unique("Updater"), "ADMIN", List.of("BASIC_UPDATE"))).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(createUser(root, "acme", deleter, createRole(root, "acme", unique("Deleter"), "ADMIN", List.of("BASIC_DELETE"))).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(createUser(root, "acme", reader, createRole(root, "acme", unique("Reader"), "ADMIN", List.of("BASIC_READ"))).getStatusCode()).isEqualTo(HttpStatus.OK);
        String target = unique("tgt");
        register("acme", target, "USER", false);

        // update: PATCH and POST work, but not read or delete.
        String updaterToken = token("acme", updater);
        assertThat(status(HttpMethod.PATCH, "/admin/users/" + target, null, updaterToken, Map.of("firstname", "X"))).isEqualTo(HttpStatus.OK);
        assertThat(readStatus(updaterToken)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(writeStatus(updaterToken)).isEqualTo(HttpStatus.OK);  // POST needs BASIC_UPDATE too
        assertThat(status(HttpMethod.DELETE, "/admin/users/" + target, null, updaterToken, null)).isEqualTo(HttpStatus.FORBIDDEN);

        // read: GET works, but PATCH, POST and DELETE don't.
        String readerToken = token("acme", reader);
        assertThat(readStatus(readerToken)).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.PATCH, "/admin/users/" + target, null, readerToken, Map.of("firstname", "X"))).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(status(HttpMethod.DELETE, "/admin/users/" + target, null, readerToken, null)).isEqualTo(HttpStatus.FORBIDDEN);

        // delete: the request gets past the permission check (this service has no DELETE route, so it is a 404/405, not a 403).
        String deleterToken = token("acme", deleter);
        assertThat(status(HttpMethod.DELETE, "/admin/users/" + target, null, deleterToken, null)).isNotEqualTo(HttpStatus.FORBIDDEN).isNotEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(status(HttpMethod.PATCH, "/admin/users/" + target, null, deleterToken, Map.of("firstname", "X"))).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Autowired private AccessMigration migration;
    @Autowired private TenantService tenants;

    @Test
    void oldPermissionsAndRoleLinksAreMigratedToTheSingleCollection() {
        String root = superadminToken();
        String tag = unique("Mig");
        String mine = tag.toLowerCase() + ".mine";
        String shared = tag.toLowerCase() + ".shared";
        // Data as the previous version left it: `key` documents in a `permissions` collection per database, and roles linking the old names.
        MongoTemplate defaults = tenants.defaultsDb();
        defaults.insert(new Document(Map.of("key", "read", "builtIn", true)), "permissions");
        defaults.insert(new Document(Map.of("key", shared, "description", "Shared")), "permissions");
        tenants.rawDb("acme").insert(new Document(Map.of("key", mine)), "permissions");
        defaults.insert(oldRole(tag + "D", List.of("read", "modify", shared)), "roles");
        tenants.rawDb("acme").insert(oldRole(tag + "A", List.of("create", "update", mine)), "roles");

        migration.migrate();
        migration.migrate(); // idempotent

        List<Map> migrated = roles(root, "&q=" + tag);
        assertThat(migrated).extracting(r -> r.get("id")).containsExactly(tag + "A", tag + "D");
        assertThat(migrated).extracting(r -> r.get("customers")).containsExactly(List.of("acme"), List.of("ALL"));
        assertThat(migrated).extracting(r -> r.get("permissions"))
                .containsExactly(List.of("BASIC_UPDATE", mine), List.of("BASIC_READ", "BASIC_UPDATE", "BASIC_DELETE", shared));
        List<Map> moved = permissions(root, "&q=" + tag.toLowerCase());
        assertThat(moved).extracting(p -> p.get("id")).containsExactly(mine, shared);
        assertThat(moved).extracting(p -> p.get("customers")).containsExactly(List.of("acme"), List.of("ALL"));
        assertThat(permissions(root, "")).extracting(p -> p.get("id")).doesNotContain("read");
        assertThat(defaults.findAll(Document.class, "permissions")).noneMatch(d -> d.containsKey("key"));
        assertThat(defaults.findAll(Document.class, "permissions_old")).extracting(d -> d.get("key")).contains("read", shared);
        assertThat(defaults.findAll(Document.class, "roles")).noneMatch(d -> d.containsKey("name"));
        assertThat(defaults.findAll(Document.class, "roles_old")).extracting(d -> d.get("name")).contains(tag + "D");
    }

    private static Document oldRole(String name, List<String> keys) {
        return new Document(Map.of("name", name, "accountType", "ADMIN", "permissionKeys", keys, "builtIn", false));
    }

    @Test
    void aPermissionDocumentHasOnlyItsOwnFieldsWithTheNameAsId() {
        String root = superadminToken();
        String name = unique("DOC_");
        assertThat(call(HttpMethod.POST, PERMISSIONS, null, root, Map.of("name", name, "description", "d")).getStatusCode()).isEqualTo(HttpStatus.OK);
        Document stored = tenants.defaultsDb().findById(name, Document.class, "permissions");
        assertThat(stored.keySet()).containsExactlyInAnyOrder("_id", "description", "builtIn", "customers", "createdBy", "createdAt");
        assertThat(stored.get("builtIn")).isEqualTo(false);
        assertThat(stored.get("customers")).isEqualTo(List.of());
    }

    @Test
    void aProvisionedAdminHoldsTheBuiltInAdminRole() {
        String legacy = unique("old");
        register("acme", legacy, "ADMIN", true);
        String token = token("acme", legacy);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);
        ResponseEntity<Map> verify = rest.postForEntity("/auth/verify", Map.of("token", token), Map.class);
        assertThat(verify.getBody()).containsEntry("permission", "BOTH").containsEntry("activeProfile", "ADMIN");
        assertThat((List) verify.getBody().get("permissions")).containsExactlyInAnyOrder("BASIC_DELETE", "BASIC_READ", "BASIC_UPDATE");
        assertThat(verify.getBody()).containsEntry("role", "ADMIN");
    }

    @Test
    void aRoleForAllIsAssignableEverywhereAndEditsReachAllHolders() {
        String root = superadminToken();
        String tag = unique("Aud");
        String view = tag.toLowerCase() + ".view";
        assertThat(createPermission(root, view, "ALL").getStatusCode()).isEqualTo(HttpStatus.OK);
        String auditor = createRole(root, null, tag, "ADMIN", List.of("BASIC_READ", view));
        String inAcme = unique("ann");
        String inOther = unique("oli");
        assertThat(createUser(root, "acme", inAcme, auditor).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(createUser(root, "other", inOther, auditor).getStatusCode()).isEqualTo(HttpStatus.OK);
        String acmeToken = token("acme", inAcme);
        String otherToken = token("other", inOther);
        assertThat(readStatus(acmeToken)).isEqualTo(HttpStatus.OK);
        assertThat(readStatus(otherToken)).isEqualTo(HttpStatus.OK);

        // Names are unique ignoring case; a role for ALL can't use one customer's permission, that customer's role can.
        assertThat(status(HttpMethod.POST, ROLES, null, root, roleBody(tag.toUpperCase(), "acme", List.of()))).isEqualTo(HttpStatus.CONFLICT);
        String own = unique("own") + ".do";
        assertThat(createPermission(root, own, "acme").getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.POST, ROLES, null, root, roleBody(unique("Bad"), "ALL", List.of(own)))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.POST, ROLES, null, root, roleBody(unique("Mix"), "acme", List.of("BASIC_READ", own)))).isEqualTo(HttpStatus.OK);

        // Editing reaches every holder at once.
        assertThat(updateRole(root, auditor, Map.of("permissions", List.of(view))).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(readStatus(acmeToken)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(readStatus(otherToken)).isEqualTo(HttpStatus.FORBIDDEN);

        // A held role can't be deleted or taken from its holders' customer; a linked permission can't be deleted.
        assertThat(status(HttpMethod.DELETE, ROLES + "/" + auditor, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
        assertThat(updateRole(root, auditor, Map.of("customers", List.of("acme"))).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(status(HttpMethod.DELETE, PERMISSIONS + "/" + view, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
    }

    @Test
    void adminAndUserAreBuiltInAndCantBeChangedOrDeleted() {
        String root = superadminToken();
        Map admin = roles(root, "&q=ADMIN").stream().filter(r -> "ADMIN".equals(r.get("id"))).findFirst().orElseThrow();
        Map user = roles(root, "&q=USER").stream().filter(r -> "USER".equals(r.get("id"))).findFirst().orElseThrow();
        assertThat(admin).containsEntry("builtIn", true).containsEntry("accountType", "ADMIN")
                .containsEntry("customers", List.of("ALL")).containsEntry("permissions", List.of("ALL"));
        assertThat(user).containsEntry("builtIn", true).containsEntry("accountType", "USER")
                .containsEntry("customers", List.of("ALL")).containsEntry("permissions", List.of("BASIC_READ"));
        assertThat(tenants.defaultsDb().findById("ADMIN", Document.class, "roles").keySet())
                .containsExactlyInAnyOrder("_id", "description", "builtIn", "customers", "permissions", "createdBy", "createdAt");
        assertThat(status(HttpMethod.DELETE, ROLES + "/ADMIN", null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(updateRole(root, "USER", Map.of("description", "x")).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        // ADMIN grants every permission open to the customer.
        String holder = unique("hal");
        assertThat(createUser(root, "acme", holder, "ADMIN").getStatusCode()).isEqualTo(HttpStatus.OK);
        String token = token("acme", holder);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);

        // USER links BASIC_READ but its holders are plain users, so the admin area stays closed to them.
        String member = unique("uma");
        assertThat(createUser(root, "acme", member, "USER").getBody()).containsEntry("activeProfile", "USER");
        assertThat(readStatus(token("acme", member))).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void aRolesAccountTypeFollowsItsPermissionsAndMovesItsHolders() {
        String root = superadminToken();
        String tag = unique("Auto");
        String ownKey = tag.toLowerCase() + ".thing";
        assertThat(createPermission(root, ownKey, "acme").getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(call(HttpMethod.POST, ROLES, null, root, roleBody(tag + "P", "acme", List.of(ownKey))).getBody()).containsEntry("accountType", "USER");

        String roleId = createRole(root, "acme", tag + "R", "ADMIN", List.of("BASIC_READ"));
        String member = unique("sam");
        assertThat(createUser(root, "acme", member, roleId).getBody()).containsEntry("activeProfile", "ADMIN");
        String token = token("acme", member);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);

        assertThat(updateRole(root, roleId, Map.of("permissions", List.of(ownKey))).getBody()).containsEntry("accountType", "USER");
        assertThat(readStatus(token)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(rest.postForEntity("/auth/verify", Map.of("token", token), Map.class).getBody()).containsEntry("activeProfile", "USER");
        assertThat(updateRole(root, roleId, Map.of("permissions", List.of(ownKey, "BASIC_READ"))).getBody()).containsEntry("accountType", "ADMIN");
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);

        // Delete works once nobody holds it.
        assertThat(status(HttpMethod.DELETE, ROLES + "/" + roleId, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
        String other = createRole(root, "acme", unique("Other"), "USER", List.of());
        assertThat(assign(root, "acme", member, other).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.DELETE, ROLES + "/" + roleId, null, root, null)).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.DELETE, ROLES + "/" + roleId, null, root, null)).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void builtInPermissionsCantBeChangedOrDeleted() {
        String root = superadminToken();
        for (String name : List.of("BASIC_READ", "BASIC_UPDATE", "BASIC_DELETE")) {
            Map found = permissions(root, "&q=" + name).get(0);
            assertThat(found).containsEntry("id", name).containsEntry("builtIn", true).containsEntry("customers", List.of("ALL"));
            assertThat(status(HttpMethod.PATCH, PERMISSIONS + "/" + name, null, root, Map.of("description", "x"))).isEqualTo(HttpStatus.BAD_REQUEST);
            assertThat(status(HttpMethod.DELETE, PERMISSIONS + "/" + name, null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
        }
    }

    @Test
    void thePermissionCatalogGuardsNamesProjectsAndLinkedDeletes() {
        String root = superadminToken();
        String name = unique("Pk") + ".Manage";
        ResponseEntity<Map> created = createPermission(root, name, "acme");
        assertThat(created.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(created.getBody()).containsEntry("id", name).containsEntry("builtIn", false).containsEntry("customers", List.of("acme"));
        // Unique ignoring case; old built-in names, malformed names and unknown projects are refused.
        assertThat(createPermission(root, name.toUpperCase()).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(createPermission(root, "basic_read").getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(createPermission(root, "Read").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(createPermission(root, "Not A Name!").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(createPermission(root, unique("p"), "security").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        // Only the listed project may link it.
        assertThat(call(HttpMethod.POST, ROLES, null, root, roleBody(unique("No"), "other", List.of(name))).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(permissions(root, "&customer=other")).extracting(p -> p.get("id")).contains("BASIC_READ").doesNotContain(name);
        // The project filter leaves out what is open to every project.
        assertThat(permissions(root, "&only=acme&q=" + name)).extracting(p -> p.get("id")).containsExactly(name);
        assertThat(permissions(root, "&only=acme")).extracting(p -> p.get("id")).doesNotContain("BASIC_READ");
        assertThat(permissions(root, "&only=other")).extracting(p -> p.get("id")).doesNotContain(name);

        String roleId = createRole(root, "acme", unique("Linker"), "USER", List.of(name));
        String path = PERMISSIONS + "/" + name;
        assertThat(status(HttpMethod.DELETE, path, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
        assertThat(status(HttpMethod.PATCH, path, null, root, Map.of("customers", List.of("other")))).isEqualTo(HttpStatus.CONFLICT);
        assertThat(call(HttpMethod.PATCH, path, null, root, Map.of("customers", List.of("other", "acme"))).getBody())
                .containsEntry("customers", List.of("acme", "other"));
        assertThat(updateRole(root, roleId, Map.of("permissions", List.of())).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.DELETE, path, null, root, null)).isEqualTo(HttpStatus.OK);
        // A role can't link a permission nobody defined.
        assertThat(call(HttpMethod.POST, ROLES, null, root, roleBody(unique("Ghost"), "acme", List.of("ghost.key"))).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    void aPermissionCanBeRenamedAndRolesThatLinkItFollow() {
        String root = superadminToken();
        String tag = unique("rn");
        String oldName = tag + ".view";
        String newName = tag + ".SEE";
        assertThat(createPermission(root, oldName, "ALL").getStatusCode()).isEqualTo(HttpStatus.OK);
        String roleId = createRole(root, null, tag + "Role", "ADMIN", List.of("BASIC_READ", oldName));
        createRole(root, null, tag + "Mine", "USER", List.of(oldName));

        ResponseEntity<Map> renamed = call(HttpMethod.PATCH, PERMISSIONS + "/" + oldName, null, root, Map.of("name", newName, "description", "New"));
        assertThat(renamed.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(renamed.getBody()).containsEntry("id", newName).containsEntry("description", "New").containsEntry("customers", List.of("ALL"));
        assertThat(permissions(root, "&q=" + tag)).extracting(p -> p.get("id")).containsExactly(newName);
        for (Map role : roles(root, "&q=" + tag)) {
            assertThat((List) role.get("permissions")).contains(newName).doesNotContain(oldName);
        }

        // A holder's access follows.
        String holder = unique("rho");
        assertThat(createUser(root, "acme", holder, roleId).getStatusCode()).isEqualTo(HttpStatus.OK);
        ResponseEntity<Map> verify = rest.postForEntity("/auth/verify", Map.of("token", token("acme", holder)), Map.class);
        assertThat((List) verify.getBody().get("permissions")).containsExactlyInAnyOrder("BASIC_READ", newName);

        assertThat(status(HttpMethod.PATCH, PERMISSIONS + "/" + newName, null, root, Map.of("name", "BASIC_READ"))).isEqualTo(HttpStatus.CONFLICT);
        assertThat(status(HttpMethod.PATCH, PERMISSIONS + "/missing", null, root, Map.of("description", "x"))).isEqualTo(HttpStatus.NOT_FOUND);
        assertThat(status(HttpMethod.PATCH, PERMISSIONS + "/" + newName, null, token("acme", registerAdmin()), Map.of("description", "x"))).isEqualTo(HttpStatus.FORBIDDEN);
    }

    private String registerAdmin() {
        String name = unique("pa");
        register("acme", name, "ADMIN", true);
        return name;
    }

    @Test
    void superadminCreatesUsersWithARole() {
        String root = superadminToken();
        String adminRole = createRole(root, "acme", unique("Boss"), "ADMIN", List.of("BASIC_READ"));
        String userRole = createRole(root, "acme", unique("Plain"), "USER", List.of());
        String adminName = unique("cora");
        ResponseEntity<Map> admin = call(HttpMethod.POST, "/superadmin/projects/acme/users", null, root,
                Map.of("username", adminName.toUpperCase(), "email", adminName + "@acme.dev", "password", PASSWORD, "firstname", "Cora", "roleId", adminRole));
        assertThat(admin.getStatusCode()).isEqualTo(HttpStatus.OK);
        // Usernames are stored lower-case, like the other apps do; an admin-type role makes an administrator.
        assertThat(admin.getBody()).containsEntry("username", adminName).containsEntry("activeProfile", "ADMIN").containsEntry("role", adminRole);
        assertThat(readStatus(token("acme", adminName))).isEqualTo(HttpStatus.OK);

        String userName = unique("pat");
        ResponseEntity<Map> user = createUser(root, "acme", userName, userRole);
        assertThat(user.getBody()).containsEntry("activeProfile", "USER");
        assertThat(login("acme", userName).getStatusCode()).isEqualTo(HttpStatus.OK);

        assertThat(createUser(root, "acme", userName, userRole).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
    }

    @Test
    void superadminCreateRejectsBadInput() {
        String root = superadminToken();
        String roleId = createRole(root, "acme", unique("Any"), "USER", List.of());
        String name = unique("bad");
        String path = "/superadmin/projects/acme/users";
        assertThat(status(HttpMethod.POST, path, null, root, Map.of("username", name, "email", name + "@acme.dev", "password", PASSWORD))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.POST, path, null, root, Map.of("username", name, "email", name + "@acme.dev", "password", PASSWORD, "roleId", "nope"))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.POST, path, null, root, Map.of("username", name, "email", name + "@acme.dev", "password", "short", "roleId", roleId))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.POST, "/superadmin/projects/security/users", null, root, Map.of("username", name, "email", name + "@acme.dev", "password", PASSWORD, "roleId", roleId))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.POST, "/superadmin/projects/nope/users", null, root, Map.of("username", name, "email", name + "@acme.dev", "password", PASSWORD, "roleId", roleId))).isEqualTo(HttpStatus.BAD_REQUEST);
        // A role of another project isn't usable here.
        String otherRole = createRole(root, "other", unique("Theirs"), "USER", List.of());
        assertThat(status(HttpMethod.POST, path, null, root, Map.of("username", name, "email", name + "@acme.dev", "password", PASSWORD, "roleId", otherRole))).isEqualTo(HttpStatus.BAD_REQUEST);
        // A project admin's own token can't reach any of it.
        String projectAdmin = unique("pa");
        register("acme", projectAdmin, "ADMIN", true);
        assertThat(status(HttpMethod.POST, path, null, token("acme", projectAdmin), Map.of("username", name, "email", name + "@acme.dev", "password", PASSWORD, "roleId", roleId))).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(status(HttpMethod.POST, ROLES, null, token("acme", projectAdmin), roleBody(unique("x"), "acme", List.of()))).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void roleListsPageFilterAndSearch() {
        String root = superadminToken();
        String tag = unique("Page");
        createRole(root, null, tag + "A", "USER", List.of());
        createRole(root, "acme", tag + "B", "USER", List.of());
        createRole(root, "other", tag + "C", "USER", List.of());

        ResponseEntity<Map> first = call(HttpMethod.GET, ROLES + "?q=" + tag + "&size=2&page=0", null, root, null);
        assertThat(((Number) first.getBody().get("total")).intValue()).isEqualTo(3);
        assertThat((List<Map>) first.getBody().get("items")).extracting(r -> r.get("id")).containsExactly(tag + "A", tag + "B");
        // What a customer can assign, and only what names it.
        assertThat(roles(root, "&q=" + tag + "&customer=acme")).extracting(r -> r.get("id")).containsExactly(tag + "A", tag + "B");
        assertThat(roles(root, "&q=" + tag + "&only=acme")).extracting(r -> r.get("id")).containsExactly(tag + "B");
    }

    @Test
    void aSuperadminCanAddAndEditACustomer() {
        String root = superadminToken();
        String name = unique("c-");
        Map<String, Object> body = Map.of("name", name, "sessionTokenTimeout", 720, "verificationTokenTimeout", 15);
        ResponseEntity<Map> added = call(HttpMethod.POST, "/superadmin/customers", null, root, body);
        assertThat(added.getBody()).containsEntry("enabled", false).containsEntry("sessionTokenTimeout", 720).containsEntry("configured", false);
        assertThat(call(HttpMethod.POST, "/superadmin/customers", null, root, body).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(call(HttpMethod.POST, "/superadmin/customers", null, root, Map.of("name", unique("c-"))).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(call(HttpMethod.POST, "/superadmin/customers", null, root, Map.of("name", "Not Valid")).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        String path = "/superadmin/customers/" + name;
        assertThat(call(HttpMethod.PATCH, path, null, root, Map.of("description", "Shop", "sessionTokenTimeout", 2, "verificationTokenTimeout", 10)).getBody())
                .containsEntry("description", "Shop").containsEntry("sessionTokenTimeout", 2);
        assertThat(status(HttpMethod.PATCH, path, null, root, Map.of("sessionTokenTimeout", 0, "verificationTokenTimeout", 10))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.PATCH, path, null, root, Map.of("description", "Shop"))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(tenants.defaultsDb().findById(name, Document.class, "customers").keySet())
                .containsExactlyInAnyOrder("_id", "description", "admins", "users", "authentication", "sessionTokenTimeout", "verificationTokenTimeout");
    }

    private ResponseEntity<Map> setProjectEnabled(String root, String customer, boolean enabled) {
        return call(HttpMethod.PATCH, "/superadmin/customers/" + customer + "/enabled", null, root, Map.of("enabled", enabled));
    }

    @Test
    void aDisabledProjectCannotAuthenticateButTheSuperadminCanStillManageIt() {
        String root = superadminToken();
        String admin = unique("dee");
        String member = unique("mel");
        register("other", member, "USER", false);
        register("other", admin, "ADMIN", true);
        String adminToken = token("other", admin);
        ResponseEntity<Map> session = call(HttpMethod.POST, "/auth/session/login", "other", null, Map.of("username", member, "password", PASSWORD));
        assertThat(session.getStatusCode()).isEqualTo(HttpStatus.OK);
        String memberToken = (String) session.getBody().get("token");

        try {
            ResponseEntity<Map> off = setProjectEnabled(root, "other", false);
            assertThat(off.getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(off.getBody()).containsEntry("enabled", false);

            // Nothing in the project can sign in, sign up, refresh, verify or reach its admin routes.
            assertThat(login("other", member).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(status(HttpMethod.POST, "/auth/register", "other", null,
                    Map.of("username", unique("new"), "email", unique("n") + "@other.dev", "password", PASSWORD))).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(status(HttpMethod.POST, "/auth/session/login", "other", null, Map.of("username", member, "password", PASSWORD))).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(status(HttpMethod.GET, "/auth/me", null, memberToken, null)).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(status(HttpMethod.GET, "/admin/users", null, adminToken, null)).isEqualTo(HttpStatus.FORBIDDEN);
            ResponseEntity<Map> verify = rest.postForEntity("/auth/verify", Map.of("token", adminToken), Map.class);
            assertThat(verify.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
            assertThat(verify.getBody()).containsEntry("valid", false);

            // Other projects are untouched.
            assertThat(login("acme", unique("nobody")).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);

            // The superadmin still sees and manages the disabled project.
            ResponseEntity<List> projects = callList("/superadmin/customers", root);
            assertThat(projects.getBody()).anySatisfy(p -> assertThat((Map) p).containsEntry("customer", "other").containsEntry("enabled", false));
            assertThat(status(HttpMethod.GET, "/superadmin/projects/other/users", null, root, null)).isEqualTo(HttpStatus.OK);
        } finally {
            assertThat(setProjectEnabled(root, "other", true).getStatusCode()).isEqualTo(HttpStatus.OK);
        }

        assertThat(login("other", member).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.GET, "/admin/users", null, adminToken, null)).isEqualTo(HttpStatus.OK);
    }

    @Test
    void onlyASuperadminCanSwitchAProjectAndNotTheSecurityTenant() {
        String root = superadminToken();
        assertThat(setProjectEnabled(root, "security", false).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(setProjectEnabled(root, "nope", false).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.PATCH, "/superadmin/customers/acme/enabled", null, root, Map.of())).isEqualTo(HttpStatus.BAD_REQUEST);
        String projectAdmin = unique("pa");
        register("acme", projectAdmin, "ADMIN", true);
        assertThat(status(HttpMethod.PATCH, "/superadmin/customers/acme/enabled", null, token("acme", projectAdmin), Map.of("enabled", false)))
                .isEqualTo(HttpStatus.FORBIDDEN);
        // Still enabled: the admin's own token keeps working.
        assertThat(status(HttpMethod.GET, "/admin/users", null, token("acme", projectAdmin), null)).isEqualTo(HttpStatus.OK);
    }

    @Test
    void usersListPagesAcrossProjectsInProjectThenUsernameOrder() {
        String root = superadminToken();
        String tag = unique("zz");
        for (int i = 1; i <= 3; i++) register("acme", tag + "a" + i, "USER", false);
        for (int i = 1; i <= 2; i++) register("other", tag + "b" + i, "USER", false);
        String base = "/superadmin/users?q=" + tag + "&size=2";

        ResponseEntity<Map> first = call(HttpMethod.GET, base + "&page=0", null, root, null);
        assertThat(((Number) first.getBody().get("total")).intValue()).isEqualTo(5);
        assertThat(names((List) first.getBody().get("items"))).containsExactly("acme/" + tag + "a1", "acme/" + tag + "a2");
        // The second page straddles the two projects.
        assertThat(names((List) call(HttpMethod.GET, base + "&page=1", null, root, null).getBody().get("items")))
                .containsExactly("acme/" + tag + "a3", "other/" + tag + "b1");
        assertThat(names((List) call(HttpMethod.GET, base + "&page=2", null, root, null).getBody().get("items")))
                .containsExactly("other/" + tag + "b2");

        ResponseEntity<Map> one = call(HttpMethod.GET, "/superadmin/users?q=" + tag + "&customer=other", null, root, null);
        assertThat(((Number) one.getBody().get("total")).intValue()).isEqualTo(2);
        assertThat(status(HttpMethod.GET, "/superadmin/users?customer=security", null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    private static List<String> names(List<?> items) {
        return items.stream().map(i -> ((Map) i).get("customer") + "/" + ((Map) ((Map) i).get("user")).get("username")).map(String::valueOf).toList();
    }

    @Test
    void superadminRoutesAreForSuperadminsOfTheSecurityTenantOnly() {
        assertThat(status(HttpMethod.GET, "/superadmin/customers", null, null, null)).isEqualTo(HttpStatus.UNAUTHORIZED);

        // ADMIN registered with the provision secret in a project: valid token, wrong role and tenant.
        String projectAdmin = unique("pa");
        register("acme", projectAdmin, "ADMIN", true);
        assertThat(status(HttpMethod.GET, "/superadmin/customers", null, token("acme", projectAdmin), null)).isEqualTo(HttpStatus.FORBIDDEN);

        // SUPERADMIN is only grantable in the security tenant; elsewhere the role falls back to USER.
        String fake = unique("fake");
        register("acme", fake, "SUPERADMIN", true);
        ResponseEntity<Map> fakeLogin = login("acme", fake);
        assertThat((Map<String, Object>) fakeLogin.getBody().get("user")).containsEntry("activeProfile", "USER");
        assertThat(status(HttpMethod.GET, "/superadmin/customers", null, token("acme", fake), null)).isEqualTo(HttpStatus.FORBIDDEN);

        // An ADMIN of the security tenant is not a SUPERADMIN either.
        String securityAdmin = unique("sa");
        register("security", securityAdmin, "ADMIN", true);
        assertThat(status(HttpMethod.GET, "/superadmin/customers", null, token("security", securityAdmin), null)).isEqualTo(HttpStatus.FORBIDDEN);

        String root = superadminToken();
        ResponseEntity<List> projects = callList("/superadmin/customers", root);
        assertThat(projects.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(projects.getBody()).extracting(p -> ((Map) p).get("customer")).containsExactlyInAnyOrder("acme", "other");
    }

    @Test
    void listingFiltersByRoleAndSearchAndAdministratorsListsAdmins() {
        String root = superadminToken();
        String admin = unique("adm");
        assertThat(createUser(root, "other", admin, "ADMIN").getStatusCode()).isEqualTo(HttpStatus.OK);
        String member = unique("plain");
        register("other", member, "USER", false);

        ResponseEntity<Map> admins = call(HttpMethod.GET, "/superadmin/projects/other/users?role=ADMIN&q=" + admin.substring(0, 6), null, root, null);
        assertThat(admins.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(((Number) admins.getBody().get("total")).intValue()).isEqualTo(1);

        ResponseEntity<Map> users = call(HttpMethod.GET, "/superadmin/projects/other/users?role=USER&q=" + member, null, root, null);
        assertThat(((Number) users.getBody().get("total")).intValue()).isEqualTo(1);

        ResponseEntity<List> administrators = callList("/superadmin/administrators?customer=other", root);
        assertThat(administrators.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(administrators.getBody()).anySatisfy(p -> assertThat(((Map) ((Map) p).get("user")).get("username")).isEqualTo(admin));
        assertThat(administrators.getBody()).noneSatisfy(p -> assertThat(((Map) ((Map) p).get("user")).get("username")).isEqualTo(member));
        assertThat(callList("/superadmin/administrators", root).getBody())
                .anySatisfy(p -> assertThat(((Map) ((Map) p).get("user")).get("username")).isEqualTo(admin));

        assertThat(status(HttpMethod.GET, "/superadmin/projects/nope/users", null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(status(HttpMethod.GET, "/superadmin/administrators?customer=nope", null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
        // A user is promoted, an administrator is demoted, not the other way round.
        assertThat(demote(root, "other", member).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        ResponseEntity<List> audit = callList("/superadmin/audit", root);
        assertThat(audit.getStatusCode()).isEqualTo(HttpStatus.OK);
    }
}
