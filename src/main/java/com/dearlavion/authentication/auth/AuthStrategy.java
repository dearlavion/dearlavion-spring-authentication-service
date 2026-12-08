package com.dearlavion.authentication.auth;

import com.dearlavion.authentication.user.model.AuthType;
import com.dearlavion.authentication.user.model.User;
import com.dearlavion.authentication.user.request.UserVoRequest;

public interface AuthStrategy {
    AuthType type();

    User authenticate(UserVoRequest vo, String customer);

    User register(UserVoRequest vo, String customer);
}
