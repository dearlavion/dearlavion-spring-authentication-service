package com.dearlavion.authentication.session;

import com.dearlavion.authentication.user.model.AccountType;

import java.util.List;

/** Request and response shapes for the cookie-session, profile and lookup endpoints. */
public final class SessionDtos {

    private SessionDtos() {}

    /** The caller's own account (no password hash). */
    public record ProfileView(String id, String username, String email, String firstname, String lastname,
                              String image, AccountType activeProfile, String customer) {}

    /** Access token for the Authorization header; the refresh token travels only in the cookie. */
    public record SessionResponse(String token, long expiresIn, ProfileView user) {}

    /** Null fields are left unchanged. */
    public record ProfileUpdateRequest(String firstname, String lastname) {}

    public record PasswordCheckRequest(String password) {}

    /** Look people up by id and/or username; both optional. */
    public record LookupRequest(List<String> ids, List<String> usernames) {}

    /** Just enough to show a person (a member list, a public page owner). */
    public record LookupEntry(String id, String username, String email, String firstname, String lastname) {}
}
