package com.dearlavion.authentication.auth;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * Emails a reset link over SMTP: to superadmins, and to users of the projects that have a reset page configured
 * ({@code PROJECT_RESET_URLS}). The token is never logged.
 */
@Slf4j
@Component
public class ResetMailer {

    private final ObjectProvider<JavaMailSender> sender;
    private final String smtpHost;
    private final String from;
    private final String securityResetUrl;
    private final Map<String, String> projectResetUrls;
    private final long ttlMinutes;

    public ResetMailer(ObjectProvider<JavaMailSender> sender,
                       @Value("${spring.mail.host:}") String smtpHost,
                       @Value("${app.mail-from}") String from,
                       @Value("${spring.mail.username:}") String smtpUsername,
                       @Value("${app.security-reset-url}") String securityResetUrl,
                       @Value("${app.project-reset-urls:}") String projectResetUrls,
                       @Value("${app.jwt-reset-expires-in-seconds}") long ttlSeconds) {
        this.sender = sender;
        this.smtpHost = smtpHost;
        this.from = from.isBlank() ? smtpUsername : from;
        this.securityResetUrl = securityResetUrl;
        this.projectResetUrls = parse(projectResetUrls);
        this.ttlMinutes = Math.max(1, ttlSeconds / 60);
    }

    /** How long a superadmin reset link works (customers set their own). */
    public long defaultTtlMinutes() {
        return ttlMinutes;
    }

    public String securityResetUrl() {
        return securityResetUrl;
    }

    /** The project's reset page, or null if this service doesn't email that project's users. */
    public String projectResetUrl(String customer) {
        return projectResetUrls.get(customer);
    }

    /** {@code customer=url} pairs separated by commas. A malformed pair stops the start-up rather than being dropped. */
    static Map<String, String> parse(String pairs) {
        Map<String, String> urls = new HashMap<>();
        for (String pair : pairs.split(",")) {
            if (pair.isBlank()) continue;
            String[] parts = pair.split("=", 2);
            if (parts.length != 2 || parts[0].isBlank() || !parts[1].trim().matches("https?://\\S+")) {
                throw new IllegalStateException("PROJECT_RESET_URLS must be customer=https://... pairs separated by commas");
            }
            urls.put(parts[0].trim(), parts[1].trim());
        }
        return Map.copyOf(urls);
    }

    /** The email that invites a new user to choose their first password. The link never expires; it works once. */
    public void sendInvite(String to, String username, String token, String url) {
        JavaMailSender mail = sender.getIfAvailable();
        if (smtpHost.isBlank() || from.isBlank() || mail == null) {
            log.warn("Invitation email not sent: set SMTP_HOST and MAIL_FROM (or SMTP_USERNAME)");
            return;
        }
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject("Set your password");
        message.setText("Hi " + username + ",\n\n"
                + "An account was created for you. Open this link to confirm your email and choose your password:\n"
                + url + "#token=" + token + "\n\n"
                + "It works once. If you can't find it later, ask for a new invitation.\n");
        CompletableFuture.runAsync(() -> {
            try {
                mail.send(message);
                log.info("Invitation email accepted by the mail server");
            } catch (Exception e) {
                log.error("Invitation email failed: {}", e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        });
    }

    /** Sends in the background, so the response takes the same time whether or not the account exists. */
    public void send(String to, String username, String token, String resetUrl, String subject, long minutes) {
        JavaMailSender mail = sender.getIfAvailable();
        if (smtpHost.isBlank() || from.isBlank() || mail == null) {
            log.warn("Password reset email not sent: set SMTP_HOST and MAIL_FROM (or SMTP_USERNAME)");
            return;
        }
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject(subject);
        // The token goes in the URL fragment, which browsers don't send to servers (so it stays out of access logs).
        message.setText("Hi " + username + ",\n\n"
                + "Open this link to choose a new password:\n" + resetUrl + "#token=" + token + "\n\n"
                + "It works once and expires in " + minutes + " minutes. "
                + "If you didn't ask for this, you can ignore this email.\n");
        CompletableFuture.runAsync(() -> {
            try {
                mail.send(message);
                log.info("Password reset email accepted by the mail server");
            } catch (Exception e) {
                log.error("Password reset email failed: {}", e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        });
    }
}
