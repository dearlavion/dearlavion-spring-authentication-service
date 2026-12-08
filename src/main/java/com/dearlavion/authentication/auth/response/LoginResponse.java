package com.dearlavion.authentication.auth.response;

public record LoginResponse(String token, LoginUserView user) {
}
