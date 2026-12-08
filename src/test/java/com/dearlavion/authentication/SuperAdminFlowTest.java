package com.dearlavion.authentication;

import com.dearlavion.authentication.access.AccessMigration;
import com.dearlavion.authentication.superadmin.PermissionRole;
import com.dearlavion.authentication.tenant.TenantService;
import com.dearlavion.authentication.user.model.Role;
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

import java.time.Instant;
import java.util.ArrayList;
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
                "app.jwt-secret-base64=NUI2RjdEM0UyQTlDNEI4RTBBMUY2RDlCM0U3QTJDOUQ0RjhFNUI2QzNBN0IxRDZGNEM5QTNFOEQyQjVGN0Ex",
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

    private void requestAdmin(String customer, String username) {
        ResponseEntity<Map> r = call(HttpMethod.POST, "/auth/admin-request", customer, null,
                Map.of("username", username, "email", username + "@" + customer + ".dev", "password", PASSWORD));
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    /** {@code customer} null means a default role/permission. */
    private String rolesPath(String customer) {
        return customer == null ? "/superadmin/defaults/roles" : "/superadmin/projects/" + customer + "/roles";
    }

    private static final String PERMISSIONS = "/superadmin/permissions";

    private ResponseEntity<Map> createPermission(String root, String name, String... projects) {
        return call(HttpMethod.POST, PERMISSIONS, null, root, Map.of("name", name, "projects", List.of(projects)));
    }

    private List<Map> permissions(String root, String query) {
        return (List<Map>) call(HttpMethod.GET, PERMISSIONS + "?size=100" + query, null, root, null).getBody().get("items");
    }

    private String createRole(String root, String customer, String name, String type, List<String> keys) {
        ResponseEntity<Map> r = call(HttpMethod.POST, rolesPath(customer), null, root,
                Map.of("name", name, "permissionKeys", keys));
        assertThat(r.getStatusCode()).isEqualTo(HttpStatus.OK);
        return (String) r.getBody().get("id");
    }

    private ResponseEntity<Map> updateRole(String root, String customer, String id, Map<String, Object> body) {
        return call(HttpMethod.PATCH, rolesPath(customer) + "/" + id, null, root, body);
    }

    private ResponseEntity<Map> approve(String superToken, String customer, String username, String status, String roleId) {
        Map<String, Object> body = roleId == null ? Map.of("status", status) : Map.of("status", status, "roleId", roleId);
        return call(HttpMethod.PATCH, "/superadmin/projects/" + customer + "/users/" + username + "/approval", null, superToken, body);
    }

    private ResponseEntity<Map> assign(String superToken, String customer, String username, String roleId) {
        return call(HttpMethod.PATCH, "/superadmin/projects/" + customer + "/users/" + username + "/role", null, superToken, Map.of("roleId", roleId));
    }

    private ResponseEntity<Map> createUser(String root, String customer, String username, String roleId) {
        return call(HttpMethod.POST, "/superadmin/projects/" + customer + "/users", null, root,
                Map.of("username", username, "email", username + "@" + customer + ".dev", "password", PASSWORD, "roleId", roleId));
    }

    private HttpStatus writeStatus(String token) {
        return status(HttpMethod.POST, "/admin/users", null, token,
                Map.of("username", unique("w"), "email", unique("e") + "@x.dev", "password", PASSWORD));
    }

    private HttpStatus readStatus(String token) {
        return status(HttpMethod.GET, "/admin/users", null, token, null);
    }

    @Test
    void requestedAdminCannotSignInUntilGivenARoleAndTheRoleDrivesAccess() {
        String root = superadminToken();
        String admin = unique("ada");
        requestAdmin("acme", admin);

        ResponseEntity<Map> pending = login("acme", admin);
        assertThat(pending.getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(pending.getBody().get("message").toString()).contains("pending approval");

        // Approving needs a role; an unknown one is refused too.
        assertThat(approve(root, "acme", admin, "APPROVED", null).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(approve(root, "acme", admin, "APPROVED", "nope").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        String reader = createRole(root, "acme", unique("Reader"), "ADMIN", List.of("BASIC_READ"));
        ResponseEntity<Map> approved = approve(root, "acme", admin, "APPROVED", reader);
        assertThat(approved.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(approved.getBody()).containsEntry("status", "APPROVED").containsEntry("roleId", reader).containsEntry("activeProfile", "ADMIN");
        assertThat((List) approved.getBody().get("permissions")).containsExactly("BASIC_READ");

        String token = token("acme", admin);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.FORBIDDEN);
        ResponseEntity<Map> verify = rest.postForEntity("/auth/verify", Map.of("token", token), Map.class);
        assertThat(verify.getBody()).containsEntry("permission", "READ").containsEntry("activeProfile", "ADMIN").containsEntry("roleId", reader);
        assertThat((List) verify.getBody().get("permissions")).containsExactly("BASIC_READ");

        // Editing the role applies to the same token straight away.
        assertThat(updateRole(root, "acme", reader, Map.of("permissionKeys", List.of("BASIC_READ", "BASIC_UPDATE"))).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);

        approve(root, "acme", admin, "REJECTED", null);
        assertThat(login("acme", admin).getStatusCode()).isEqualTo(HttpStatus.UNAUTHORIZED);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.UNAUTHORIZED);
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
        defaults.insert(new PermissionRole(null, tag + "D", null, Role.ADMIN, new ArrayList<>(List.of("read", "modify", shared)), false, "t", Instant.now()));
        tenants.rawDb("acme").insert(new PermissionRole(null, tag + "A", null, Role.ADMIN, new ArrayList<>(List.of("create", "update", mine)), false, "t", Instant.now()));

        migration.migrate();
        migration.migrate(); // idempotent

        List<List<String>> linked = ((List<Map>) call(HttpMethod.GET, "/superadmin/roles?customer=acme&q=" + tag, null, root, null).getBody().get("items"))
                .stream().map(i -> (List<String>) ((Map) i.get("role")).get("permissionKeys")).toList();
        assertThat(linked).containsExactlyInAnyOrder(
                List.of("BASIC_READ", "BASIC_UPDATE", "BASIC_DELETE", shared), List.of("BASIC_UPDATE", mine));
        List<Map> moved = permissions(root, "&q=" + tag.toLowerCase());
        assertThat(moved).extracting(p -> p.get("id")).containsExactly(mine, shared);
        assertThat(moved).extracting(p -> p.get("projects")).containsExactly(List.of("acme"), List.of("ALL"));
        assertThat(permissions(root, "")).extracting(p -> p.get("id")).doesNotContain("read");
        assertThat(defaults.findAll(Document.class, "permissions")).noneMatch(d -> d.containsKey("key"));
        assertThat(defaults.findAll(Document.class, "permissions_old")).extracting(d -> d.get("key")).contains("read", shared);
    }

    @Test
    void aPermissionDocumentHasOnlyItsOwnFieldsWithTheNameAsId() {
        String root = superadminToken();
        String name = unique("DOC_");
        assertThat(call(HttpMethod.POST, PERMISSIONS, null, root, Map.of("name", name, "description", "d")).getStatusCode()).isEqualTo(HttpStatus.OK);
        Document stored = tenants.defaultsDb().findById(name, Document.class, "permissions");
        assertThat(stored.keySet()).containsExactlyInAnyOrder("_id", "description", "builtIn", "projects", "createdBy", "createdAt");
        assertThat(stored.get("builtIn")).isEqualTo(false);
        assertThat(stored.get("projects")).isEqualTo(List.of());
    }

    @Test
    void anAdminWithoutARoleKeepsTheirLegacyAccess() {
        String legacy = unique("old");
        register("acme", legacy, "ADMIN", true);
        String token = token("acme", legacy);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);
        ResponseEntity<Map> verify = rest.postForEntity("/auth/verify", Map.of("token", token), Map.class);
        assertThat(verify.getBody()).containsEntry("permission", "BOTH").containsEntry("activeProfile", "ADMIN");
        assertThat((List) verify.getBody().get("permissions")).containsExactlyInAnyOrder("BASIC_DELETE", "BASIC_READ", "BASIC_UPDATE");
        assertThat(verify.getBody().get("roleId")).isNull();
    }

    @Test
    void aDefaultRoleIsSharedByEveryProjectAndEditsReachAllHolders() {
        String root = superadminToken();
        String tag = unique("Aud");
        assertThat(createPermission(root, tag.toLowerCase() + ".view", "ALL").getStatusCode()).isEqualTo(HttpStatus.OK);
        String auditor = createRole(root, null, tag, "ADMIN", List.of("BASIC_READ", tag.toLowerCase() + ".view"));

        // Both projects can use it without defining anything.
        String inAcme = unique("ann");
        String inOther = unique("oli");
        assertThat(createUser(root, "acme", inAcme, auditor).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(createUser(root, "other", inOther, auditor).getStatusCode()).isEqualTo(HttpStatus.OK);
        String acmeToken = token("acme", inAcme);
        String otherToken = token("other", inOther);
        assertThat(readStatus(acmeToken)).isEqualTo(HttpStatus.OK);
        assertThat(readStatus(otherToken)).isEqualTo(HttpStatus.OK);

        // A project sees it in its role list, flagged as a default, with the holders from every project counted.
        ResponseEntity<Map> list = call(HttpMethod.GET, "/superadmin/roles?customer=acme&q=" + tag, null, root, null);
        assertThat(((Number) list.getBody().get("total")).intValue()).isEqualTo(1);
        Map item = (Map) ((List) list.getBody().get("items")).get(0);
        assertThat(item.get("customer")).isNull();
        assertThat((Map) item.get("role")).containsEntry("isDefault", true).containsEntry("userCount", 2);

        // Names can't clash between a default and a project's own role, and a default role can't use a project's permission.
        assertThat(call(HttpMethod.POST, rolesPath("acme"), null, root, Map.of("name", tag.toLowerCase(), "permissionKeys", List.of())).getStatusCode())
                .isEqualTo(HttpStatus.CONFLICT);
        String own = unique("own") + ".do";
        assertThat(createPermission(root, own, "acme").getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(call(HttpMethod.POST, rolesPath(null), null, root, Map.of("name", unique("Bad"), "permissionKeys", List.of(own))).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        // A project's own role can link both a default permission and its own.
        assertThat(call(HttpMethod.POST, rolesPath("acme"), null, root, Map.of("name", unique("Mix"), "permissionKeys", List.of("BASIC_READ", own))).getStatusCode())
                .isEqualTo(HttpStatus.OK);

        // Editing the default role reaches every holder in every project at once.
        assertThat(updateRole(root, null, auditor, Map.of("permissionKeys", List.of(tag.toLowerCase() + ".view"))).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(readStatus(acmeToken)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(readStatus(otherToken)).isEqualTo(HttpStatus.FORBIDDEN);

        // Held roles can't be deleted; a default permission can't be deleted while a role links it.
        assertThat(status(HttpMethod.DELETE, rolesPath(null) + "/" + auditor, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
        assertThat(status(HttpMethod.DELETE, PERMISSIONS + "/" + tag.toLowerCase() + ".view", null, root, null)).isEqualTo(HttpStatus.CONFLICT);
    }

    private String builtInRoleId(String root, String name) {
        ResponseEntity<Map> found = call(HttpMethod.GET, "/superadmin/roles?customer=*&q=" + name, null, root, null);
        return ((List<Map>) found.getBody().get("items")).stream().map(i -> (Map) i.get("role"))
                .filter(r -> name.equals(r.get("name"))).map(r -> (String) r.get("id")).findFirst().orElseThrow();
    }

    @Test
    void adminAndUserAreBuiltInDefaultRolesThatCanBeEditedButNotRemovedOrRenamed() {
        String root = superadminToken();
        ResponseEntity<Map> found = call(HttpMethod.GET, "/superadmin/roles?customer=acme&size=100", null, root, null);
        List<Map> roles = ((List<Map>) found.getBody().get("items")).stream().map(i -> (Map) i.get("role")).toList();
        Map admin = roles.stream().filter(r -> "Admin".equals(r.get("name"))).findFirst().orElseThrow();
        Map user = roles.stream().filter(r -> "User".equals(r.get("name"))).findFirst().orElseThrow();
        assertThat(admin).containsEntry("builtIn", true).containsEntry("isDefault", true).containsEntry("accountType", "ADMIN");
        assertThat((List) admin.get("permissionKeys")).containsExactlyInAnyOrder("BASIC_READ", "BASIC_UPDATE", "BASIC_DELETE");
        assertThat(user).containsEntry("builtIn", true).containsEntry("accountType", "USER");
        assertThat((List) user.get("permissionKeys")).isEmpty();
        String adminId = (String) admin.get("id");

        assertThat(status(HttpMethod.DELETE, rolesPath(null) + "/" + adminId, null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(updateRole(root, null, adminId, Map.of("name", "Boss")).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        // The same name and a new description are fine; a project can't reuse the name.
        assertThat(updateRole(root, null, adminId, Map.of("name", "Admin", "description", "Edited")).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(call(HttpMethod.POST, rolesPath("acme"), null, root, Map.of("name", "admin", "permissionKeys", List.of())).getStatusCode())
                .isEqualTo(HttpStatus.CONFLICT);

        // Any project can use the built-in Admin role as it is, and editing what it grants applies live.
        String holder = unique("hal");
        assertThat(createUser(root, "acme", holder, adminId).getStatusCode()).isEqualTo(HttpStatus.OK);
        String token = token("acme", holder);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);
        try {
            assertThat(updateRole(root, null, adminId, Map.of("permissionKeys", List.of("BASIC_READ"))).getStatusCode()).isEqualTo(HttpStatus.OK);
            assertThat(writeStatus(token)).isEqualTo(HttpStatus.FORBIDDEN);
        } finally {
            updateRole(root, null, adminId, Map.of("permissionKeys", List.of("BASIC_READ", "BASIC_UPDATE", "BASIC_DELETE"), "description", "Full access to a customer's admin area"));
        }
        assertThat(writeStatus(token)).isEqualTo(HttpStatus.OK);
    }

    @Test
    void aRolesAccountTypeFollowsItsPermissionsAndMovesItsHolders() {
        String root = superadminToken();
        String tag = unique("Auto");
        // Linking an admin-area permission makes it an admin role; one with only your own permissions is a user role.
        String ownKey = tag.toLowerCase() + ".thing";
        assertThat(createPermission(root, ownKey, "acme").getStatusCode()).isEqualTo(HttpStatus.OK);
        ResponseEntity<Map> plain = call(HttpMethod.POST, rolesPath("acme"), null, root, Map.of("name", tag + "P", "permissionKeys", List.of(ownKey), "accountType", "ADMIN"));
        assertThat(plain.getBody()).containsEntry("accountType", "USER");  // a sent accountType is ignored

        String roleId = createRole(root, "acme", tag + "R", "ADMIN", List.of("BASIC_READ"));
        String member = unique("sam");
        assertThat(createUser(root, "acme", member, roleId).getBody()).containsEntry("activeProfile", "ADMIN");
        String token = token("acme", member);
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);

        // Take the admin-area permission away: the role, and so its holders, become plain users.
        ResponseEntity<Map> edited = updateRole(root, "acme", roleId, Map.of("permissionKeys", List.of(ownKey)));
        assertThat(edited.getBody()).containsEntry("accountType", "USER");
        assertThat(readStatus(token)).isEqualTo(HttpStatus.FORBIDDEN);
        assertThat(rest.postForEntity("/auth/verify", Map.of("token", token), Map.class).getBody()).containsEntry("activeProfile", "USER");
        // And back.
        assertThat(updateRole(root, "acme", roleId, Map.of("permissionKeys", List.of(ownKey, "BASIC_READ"))).getBody()).containsEntry("accountType", "ADMIN");
        assertThat(readStatus(token)).isEqualTo(HttpStatus.OK);

        // The built-in User role keeps its type whatever it is given.
        String userRoleId = builtInRoleId(root, "User");
        assertThat(updateRole(root, null, userRoleId, Map.of("permissionKeys", List.of("BASIC_READ"))).getBody()).containsEntry("accountType", "USER");
        updateRole(root, null, userRoleId, Map.of("permissionKeys", List.of()));

        // Delete works once nobody holds it.
        assertThat(status(HttpMethod.DELETE, rolesPath("acme") + "/" + roleId, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
        String other = createRole(root, "acme", unique("Other"), "USER", List.of());
        assertThat(assign(root, "acme", member, other).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.DELETE, rolesPath("acme") + "/" + roleId, null, root, null)).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.DELETE, rolesPath("acme") + "/" + roleId, null, root, null)).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void builtInPermissionsCantBeChangedOrDeleted() {
        String root = superadminToken();
        for (String name : List.of("BASIC_READ", "BASIC_UPDATE", "BASIC_DELETE")) {
            Map found = permissions(root, "&q=" + name).get(0);
            assertThat(found).containsEntry("id", name).containsEntry("builtIn", true).containsEntry("projects", List.of("ALL"));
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
        assertThat(created.getBody()).containsEntry("id", name).containsEntry("builtIn", false).containsEntry("projects", List.of("acme"));
        // Unique ignoring case; old built-in names, malformed names and unknown projects are refused.
        assertThat(createPermission(root, name.toUpperCase()).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(createPermission(root, "basic_read").getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(createPermission(root, "Read").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(createPermission(root, "Not A Name!").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(createPermission(root, unique("p"), "security").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        // Only the listed project may link it.
        assertThat(call(HttpMethod.POST, rolesPath("other"), null, root, Map.of("name", unique("No"), "permissionKeys", List.of(name))).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(permissions(root, "&customer=other")).extracting(p -> p.get("id")).contains("BASIC_READ").doesNotContain(name);
        // The project filter leaves out what is open to every project.
        assertThat(permissions(root, "&project=acme&q=" + name)).extracting(p -> p.get("id")).containsExactly(name);
        assertThat(permissions(root, "&project=acme")).extracting(p -> p.get("id")).doesNotContain("BASIC_READ");
        assertThat(permissions(root, "&project=other")).extracting(p -> p.get("id")).doesNotContain(name);

        String roleId = createRole(root, "acme", unique("Linker"), "USER", List.of(name));
        String path = PERMISSIONS + "/" + name;
        assertThat(status(HttpMethod.DELETE, path, null, root, null)).isEqualTo(HttpStatus.CONFLICT);
        assertThat(status(HttpMethod.PATCH, path, null, root, Map.of("projects", List.of("other")))).isEqualTo(HttpStatus.CONFLICT);
        assertThat(call(HttpMethod.PATCH, path, null, root, Map.of("projects", List.of("other", "acme"))).getBody())
                .containsEntry("projects", List.of("acme", "other"));
        assertThat(updateRole(root, "acme", roleId, Map.of("permissionKeys", List.of())).getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(status(HttpMethod.DELETE, path, null, root, null)).isEqualTo(HttpStatus.OK);
        // A role can't link a permission nobody defined.
        assertThat(call(HttpMethod.POST, rolesPath("acme"), null, root, Map.of("name", unique("Ghost"), "permissionKeys", List.of("ghost.key"))).getStatusCode())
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
        createRole(root, "acme", tag + "Mine", "USER", List.of(oldName));

        ResponseEntity<Map> renamed = call(HttpMethod.PATCH, PERMISSIONS + "/" + oldName, null, root, Map.of("name", newName, "description", "New"));
        assertThat(renamed.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(renamed.getBody()).containsEntry("id", newName).containsEntry("description", "New").containsEntry("projects", List.of("ALL"));
        assertThat(permissions(root, "&q=" + tag)).extracting(p -> p.get("id")).containsExactly(newName);
        for (Map item : (List<Map>) call(HttpMethod.GET, "/superadmin/roles?customer=acme&q=" + tag, null, root, null).getBody().get("items")) {
            assertThat((List) ((Map) item.get("role")).get("permissionKeys")).contains(newName).doesNotContain(oldName);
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
        // Usernames are stored lower-case, like the other apps do; an admin-type role is approved on the spot.
        assertThat(admin.getBody()).containsEntry("username", adminName).containsEntry("activeProfile", "ADMIN").containsEntry("status", "APPROVED");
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
        assertThat(status(HttpMethod.POST, rolesPath("acme"), null, token("acme", projectAdmin), Map.of("name", unique("x"), "permissionKeys", List.of()))).isEqualTo(HttpStatus.FORBIDDEN);
    }

    @Test
    void roleListsPageAcrossTheDefaultsAndProjectsAndSearch() {
        String root = superadminToken();
        String tag = unique("Page");
        createRole(root, null, tag + "D", "USER", List.of());
        createRole(root, "acme", tag + "A", "USER", List.of());
        createRole(root, "other", tag + "O", "USER", List.of());

        String base = "/superadmin/roles?q=" + tag + "&size=2";
        ResponseEntity<Map> first = call(HttpMethod.GET, base + "&page=0", null, root, null);
        assertThat(((Number) first.getBody().get("total")).intValue()).isEqualTo(3);
        assertThat(roleNames((List) first.getBody().get("items"))).containsExactly("defaults/" + tag + "D", "acme/" + tag + "A");
        assertThat(roleNames((List) call(HttpMethod.GET, base + "&page=1", null, root, null).getBody().get("items"))).containsExactly("other/" + tag + "O");
        // One project shows the defaults plus its own; "*" is the defaults only.
        assertThat(roleNames((List) call(HttpMethod.GET, "/superadmin/roles?q=" + tag + "&customer=acme", null, root, null).getBody().get("items")))
                .containsExactly("defaults/" + tag + "D", "acme/" + tag + "A");
        assertThat(roleNames((List) call(HttpMethod.GET, "/superadmin/roles?q=" + tag + "&customer=*", null, root, null).getBody().get("items")))
                .containsExactly("defaults/" + tag + "D");
    }

    @Test
    void aSuperadminCanAddAndEditACustomer() {
        String root = superadminToken();
        String name = unique("c-");
        ResponseEntity<Map> added = call(HttpMethod.POST, "/superadmin/customers", null, root, Map.of("name", name));
        assertThat(added.getBody()).containsEntry("enabled", false).containsEntry("session", 12).containsEntry("configured", false);
        assertThat(call(HttpMethod.POST, "/superadmin/customers", null, root, Map.of("name", name)).getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
        assertThat(call(HttpMethod.POST, "/superadmin/customers", null, root, Map.of("name", "Not Valid")).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        String path = "/superadmin/customers/" + name;
        assertThat(call(HttpMethod.PATCH, path, null, root, Map.of("description", "Shop", "session", 2)).getBody())
                .containsEntry("description", "Shop").containsEntry("session", 2);
        assertThat(status(HttpMethod.PATCH, path, null, root, Map.of("session", 0))).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(tenants.defaultsDb().findById(name, Document.class, "customers").keySet())
                .containsExactlyInAnyOrder("_id", "description", "admins", "users", "request", "authentication", "session");
    }

    private static List<String> roleNames(List<?> items) {
        return items.stream().map(i -> (((Map) i).get("customer") == null ? "defaults" : ((Map) i).get("customer")) + "/" + ((Map) ((Map) i).get("role")).get("name")).map(String::valueOf).toList();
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
    void listingFiltersByRoleStatusAndSearchAndApprovalsListPending() {
        String root = superadminToken();
        String pendingAdmin = unique("pend");
        requestAdmin("other", pendingAdmin);
        String member = unique("plain");
        register("other", member, "USER", false);

        ResponseEntity<Map> admins = call(HttpMethod.GET, "/superadmin/projects/other/users?role=ADMIN&status=PENDING&q=" + pendingAdmin.substring(0, 6), null, root, null);
        assertThat(admins.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(((Number) admins.getBody().get("total")).intValue()).isEqualTo(1);

        // Users written without a status count as approved.
        ResponseEntity<Map> approvedUsers = call(HttpMethod.GET, "/superadmin/projects/other/users?role=USER&status=APPROVED&q=" + member, null, root, null);
        assertThat(((Number) approvedUsers.getBody().get("total")).intValue()).isEqualTo(1);

        ResponseEntity<List> approvals = callList("/superadmin/approvals", root);
        assertThat(approvals.getBody()).anySatisfy(p -> assertThat(((Map) ((Map) p).get("user")).get("username")).isEqualTo(pendingAdmin));

        assertThat(status(HttpMethod.GET, "/superadmin/projects/nope/users", null, root, null)).isEqualTo(HttpStatus.BAD_REQUEST);
        // Users don't take part in approvals.
        assertThat(approve(root, "other", member, "APPROVED", "READ").getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);

        ResponseEntity<List> audit = callList("/superadmin/audit", root);
        assertThat(audit.getStatusCode()).isEqualTo(HttpStatus.OK);
    }
}
