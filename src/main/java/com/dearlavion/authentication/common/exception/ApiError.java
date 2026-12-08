package com.dearlavion.authentication.common.exception;

public record ApiError(int statusCode, Object message, String error) {
}
