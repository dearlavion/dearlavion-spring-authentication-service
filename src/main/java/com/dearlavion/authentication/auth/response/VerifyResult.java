package com.dearlavion.authentication.auth.response;

import com.dearlavion.authentication.user.model.Permission;
import com.dearlavion.authentication.user.model.AccountType;

import java.util.List;

/**
 * The shape core/notification/store-engine/booking-engine expect from POST /auth/verify. {@code permissions} are the permission
 * keys the user's role links, which is what a backend should check; {@code permission} is the older READ/MODIFY/BOTH/NONE view of
 * read and modify, kept for consumers that already read it. {@code activeProfile} is what the role makes them, worked out when asked.
 */
public record VerifyResult(boolean valid, String username, String email, String userId, AccountType activeProfile, String customer,
                           Permission permission, String role, List<String> permissions) {
}
