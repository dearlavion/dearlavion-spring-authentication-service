package com.dearlavion.authentication.auth;

import com.dearlavion.authentication.access.AccessService;
import com.dearlavion.authentication.auth.response.LoginUserView;
import com.dearlavion.authentication.user.model.User;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class AuthMapper {

    private final AccessService access;

    /** Login response user object — excludes the password hash. `customer` comes from the
     * request's own X-Customer header, not the User document. */
    public LoginUserView toLoginUserView(User user, String customer) {
        return new LoginUserView(
                user.getId(), user.getUsername(), user.getEmail(), user.getFirstname(), user.getLastname(),
                user.getPhone(), user.getImage(), access.accountType(user), user.getType(), customer
        );
    }
}
