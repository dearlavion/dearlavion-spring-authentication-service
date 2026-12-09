package com.dearlavion.authentication.access;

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
 * A permission a role can link. Its name is the document id, e.g. {@code BASIC_READ} or {@code orders.read}. All permissions live
 * in one collection in the security tenant's database; {@code customers} says which customers' roles may link each one.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Document(collection = "permissions")
public class PermissionDef {

    /** In {@code customers}: every customer. */
    public static final String ALL = "ALL";

    @Id
    private String id;
    private String description;
    private boolean builtIn;
    private List<String> customers = new ArrayList<>();
    private String createdBy;
    private Instant createdAt;

    /** Whether a role for {@code roleCustomers} may link it: it must be open to every one of them. A role for ALL or none needs ALL. */
    public boolean allowedFor(List<String> roleCustomers) {
        if (customers == null) return false;
        if (customers.contains(ALL)) return true;
        return roleCustomers != null && !roleCustomers.isEmpty() && !roleCustomers.contains(ALL) && customers.containsAll(roleCustomers);
    }
}
