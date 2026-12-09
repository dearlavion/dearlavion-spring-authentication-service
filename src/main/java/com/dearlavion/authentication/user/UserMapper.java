package com.dearlavion.authentication.user;

import com.dearlavion.authentication.user.model.AuthType;
import com.dearlavion.authentication.user.model.AccountType;
import com.dearlavion.authentication.user.model.User;
import com.dearlavion.authentication.user.request.UserVoRequest;
import com.dearlavion.authentication.user.response.UserView;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.List;

@Component
@RequiredArgsConstructor
public class UserMapper {

    private final PasswordEncoder passwordEncoder;

    public User toEntity(UserVoRequest vo, AuthType type) {
        User user = new User();
        user.setUsername(vo.username());
        user.setEmail(vo.email());
        user.setPhone(vo.phone());
        user.setPassword(vo.password() != null ? passwordEncoder.encode(vo.password()) : null);
        // Already gated by the controller (privileged roles need X-Provision-Secret); defaults to USER.
        if (vo.role() != null) user.setRole(vo.role());
        user.setType(type);
        return user;
    }

    public void applyPatch(User user, UserVoRequest u) {
        if (u.firstname() != null) user.setFirstname(u.firstname());
        if (u.lastname() != null) user.setLastname(u.lastname());
        if (u.email() != null) user.setEmail(u.email());
        if (u.phone() != null) user.setPhone(u.phone());
        if (u.role() != null) user.setRole(u.role());
        if (u.image() != null) user.setImage(u.image());
    }

    public UserView toView(User user, AccountType type, Collection<String> permissions) {
        return new UserView(
                user.getUsername(), user.getEmail(), user.getFirstname(), user.getLastname(),
                user.getPhone(), user.getImage(), type, user.isActive(),
                user.getRole(), List.copyOf(permissions),
                user.getPermissions() == null ? null : List.copyOf(user.getPermissions()),
                user.getPassword() == null && !user.isActive() && user.getType() == AuthType.SIMPLE
        );
    }
}
