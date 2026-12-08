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
 * in one collection in the security tenant's database; {@code projects} says which projects' roles may link each one.
 */
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Document(collection = "permissions")
public class PermissionDef {

    /** In {@code projects}: every project. */
    public static final String ALL = "ALL";

    @Id
    private String id;
    private String description;
    private boolean builtIn;
    private List<String> projects = new ArrayList<>();
    private String createdBy;
    private Instant createdAt;

    /** Whether a role of {@code project} may link it; {@code null} means a default role, which needs a permission for every project. */
    public boolean availableTo(String project) {
        return projects != null && (projects.contains(ALL) || (project != null && projects.contains(project)));
    }
}
