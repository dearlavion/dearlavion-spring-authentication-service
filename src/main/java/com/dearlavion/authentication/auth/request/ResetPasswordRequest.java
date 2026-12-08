package com.dearlavion.authentication.auth.request;

public record ResetPasswordRequest(String token, String newPassword) {
}
