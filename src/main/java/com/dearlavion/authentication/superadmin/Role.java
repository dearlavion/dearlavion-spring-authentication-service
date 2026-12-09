package com.dearlavion.authentication.superadmin;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.access.PermissionDef;
import com.dearlavion.authentication.user.model.AccountType;
import com.fasterxml.jackson.annotation.JsonProperty;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * A role that links permissions. Its name is the document id, e.g. {@code ADMIN}. All roles live in one collection in the
 * security tenant's database; {@code customers} says which customers can assign each one. Users hold a role by id and their
 * access follows it live: editing the role changes everyone who has it.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Document(collection = "roles")
public class Role {

    public static final String ADMIN = "ADMIN";
    public static final String USER = "USER";
    /** The role of a superadmin. It has no document: it can't be assigned to a customer's users, and no role may take the name. */
    public static final String SUPERADMIN = "SUPERADMIN";

    @Id
    private String id;
    private String description;
    private boolean builtIn;
    private List<String> customers = new ArrayList<>();
    /** Permission names, or {@code ["ALL"]} (only the built-in ADMIN) for every permission open to the customer. */
    private List<String> permissions = new ArrayList<>();
    private String createdBy;
    private Instant createdAt;

    /** Whether {@code customer} can assign it. */
    public boolean availableTo(String customer) {
        return customers != null && (customers.contains(PermissionDef.ALL) || customers.contains(customer));
    }

    /** What holding {@code roleId} makes a user; {@code role} is its document, null if it has none (or no longer exists). */
    public static AccountType typeOf(String roleId, Role role) {
        if (SUPERADMIN.equals(roleId)) return AccountType.SUPERADMIN;
        return role == null ? AccountType.USER : role.accountType();
    }

    /**
     * What a holder is, from this role alone: the built-in USER is a user although it links BASIC_READ; any other
     * role linking a BASIC_* permission (or ALL) is an admin one. Admin routes require ADMIN before looking at permissions.
     */
    @JsonProperty("accountType") // sent to the dashboard, never stored
    public AccountType accountType() {
        if (USER.equals(id) || permissions == null) return AccountType.USER;
        boolean adminArea = permissions.stream().anyMatch(p -> p.equals(PermissionDef.ALL) || p.equals(AccessService.READ)
                || p.equals(AccessService.UPDATE) || p.equals(AccessService.DELETE));
        return adminArea ? AccountType.ADMIN : AccountType.USER;
    }
}
