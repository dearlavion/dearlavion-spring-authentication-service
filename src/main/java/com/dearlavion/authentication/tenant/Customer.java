package com.dearlavion.authentication.tenant;

import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;

/**
 * One customer (an app that signs in through this service), in the {@code customers} collection of the security tenant's
 * database. {@code admins}, {@code users} and {@code request} are copies of the counts, refreshed whenever the list is read.
 */
@Getter
@NoArgsConstructor
@AllArgsConstructor
@Document(collection = "customers")
public class Customer {

    public static final int DEFAULT_SESSION_HOURS = 12;

    /** The slug sent as X-Customer. */
    @Id
    private String id;
    private String description;
    private long admins;
    private long users;
    private long request;
    /** Whether people can authenticate. */
    private boolean authentication;
    /** How long a session lasts, in hours. */
    private int session;
}
