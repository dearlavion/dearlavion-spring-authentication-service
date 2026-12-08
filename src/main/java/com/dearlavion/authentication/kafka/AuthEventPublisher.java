package com.dearlavion.authentication.kafka;

public interface AuthEventPublisher {
    void publish(AuthEventType type, Object payload);
}
