package com.dearlavion.authentication.user.model;

/** What kind of account a user holds, worked out from their role. ADMIN/STAFF are privileged (admin on consuming backends); USER is a normal user.
 * SUPERADMIN exists only in the security tenant and manages admins across every project. */
public enum AccountType {
    SUPERADMIN,
    ADMIN,
    STAFF,
    USER
}
