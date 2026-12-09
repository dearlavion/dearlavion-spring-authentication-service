package com.dearlavion.authentication.tenant;

import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

/** At startup, gives every project in the CUSTOMERS setting its document in the customers collection. */
@Component
@RequiredArgsConstructor
public class CustomerSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(CustomerSeeder.class);

    private final TenantService tenants;

    @Override
    public void run(ApplicationArguments args) {
        try {
            tenants.migrateCustomerTimeouts();
            tenants.projects().forEach(tenants::customer);
        } catch (RuntimeException e) {
            log.warn("Could not add the configured customers to the 'customers' collection; each is added on first use", e);
        }
    }
}
