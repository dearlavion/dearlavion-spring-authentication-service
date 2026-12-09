package com.dearlavion.authentication.user.model;

import lombok.Getter;
import lombok.Setter;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.util.ArrayList;
import java.util.List;

/**
 * A user. Same `users` collection and field names as the Java v1 / NestJS v2 services so all
 * stacks read the same documents. Passwords are bcrypt hashes (interoperable across Spring's
 * BCryptPasswordEncoder and Node's bcryptjs). Lives in a per-customer `authentication-<customer>`
 * database, resolved dynamically at request time by {@link com.dearlavion.authentication.tenant.TenantService}
 * — never bound to one fixed database the way a plain MongoRepository would be.
 */
@Getter
@Setter
@Document(collection = "users")
public class User {

    @Id
    private String id;

    private String username;

    private String firstname;

    private String lastname;

    private String email;

    private String phone;

    private String password;

    private String image;

    private AuthType type = AuthType.SIMPLE;

    /** Soft-delete flag for admin user management — false blocks login without removing the
     * document, so orders/payments/kits elsewhere that reference this user by id aren't orphaned. */
    private boolean active = true;

    /** The role this user holds: the id of a role in the security tenant's {@code roles} collection, or SUPERADMIN. Defaults to USER. */
    private String role = "USER";

    /** What this user may do besides what their role gives them (permission names). New users start with BASIC_READ. */
    private List<String> permissions = new ArrayList<>(List.of("BASIC_READ"));

}
