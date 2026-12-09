package com.dearlavion.authentication.user.response;

import com.dearlavion.authentication.user.model.AccountType;

import java.util.List;

/** Public projection of a user (no password), returned by GET /auth/user/{username} and the admin user-management
 * endpoints. {@code role} is the role they hold, {@code permissions} everything they may do (the role's plus their own) and
 * {@code ownPermissions} the ones set on the user (null: all of the role's); {@code pending}: invited, waiting for them to set a password; {@code activeProfile} is what the
 * role makes them (ADMIN, USER or SUPERADMIN), worked out when asked and never stored. */
public record UserView(
        String username,
        String email,
        String firstname,
        String lastname,
        String phone,
        String image,
        AccountType activeProfile,
        boolean active,
        String role,
        List<String> permissions,
        List<String> ownPermissions,
        boolean pending
) {
}
