package com.dearlavion.authentication.auth.response;

import com.dearlavion.authentication.user.model.AuthType;
import com.dearlavion.authentication.user.model.AccountType;

/** Login response user object — excludes the password hash. */
public record LoginUserView(
        String id, String username, String email, String firstname, String lastname,
        String phone, String image, AccountType activeProfile, AuthType type, String customer
) {
}
