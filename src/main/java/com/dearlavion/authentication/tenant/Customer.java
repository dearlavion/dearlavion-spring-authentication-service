package com.dearlavion.authentication.tenant;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * One customer (an app that signs in through this service), in the {@code customers} collection of the security tenant's
 * database. {@code admins} and {@code users} are copies of the counts, refreshed whenever the list is read.
 */
@Getter
@NoArgsConstructor
@AllArgsConstructor
@Document(collection = "customers")
public class Customer {

    /** Minutes: 12 hours. */
    public static final int DEFAULT_SESSION_TOKEN_TIMEOUT = 720;
    /** Minutes. */
    public static final int DEFAULT_VERIFICATION_TOKEN_TIMEOUT = 15;

    /** The slug sent as X-Customer. */
    @Id
    private String id;
    private String description;
    private long admins;
    private long users;
    /** Whether people can authenticate. */
    private boolean authentication;
    /** How long a session (and a login token) lasts, in minutes. */
    private int sessionTokenTimeout;
    /** How long an email verification link works, in minutes. */
    private int verificationTokenTimeout;
    /** The role new sign-ups get. A role that doesn't make its holders administrators. */
    private String defaultUserRole = "USER";
}
