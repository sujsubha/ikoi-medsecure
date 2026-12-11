package com.medsecure.common;

/** Ordered classification levels (ADR-020). Declaration order is the sensitivity order. */
public enum Classification {
    PUBLIC,
    INTERNAL,
    RESTRICTED;

    /** True when a user with this clearance may read a record with the given classification. */
    public boolean covers(Classification recordClassification) {
        return this.compareTo(recordClassification) >= 0;
    }
}
