package io.janus.mail;

import io.janus.common.JanusProperties;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.Properties;

/**
 * Sends email over SMTP. Messages are sent after the surrounding transaction commits, so nobody gets an
 * activation link for an account that was rolled back. Delivery is recorded in email_log without the body:
 * the links in these emails are secrets. With no SMTP host configured, email is off and the console
 * shows links to administrators instead.
 */
@Service
public class Mailer {

    private static final Logger log = LoggerFactory.getLogger(Mailer.class);

    public record Email(String to, String template, String subject, String text, String html) {}

    private final JavaMailSender sender;
    private final JanusProperties props;
    private final JdbcClient db;

    public Mailer(ObjectProvider<JavaMailSender> provided, JanusProperties props, JdbcClient db) {
        this.props = props;
        this.db = db;
        this.logOnly = provided.getIfAvailable() == null && props.mail() != null && LOG_ONLY.equals(props.mail().host());
        this.sender = logOnly ? null : provided.getIfAvailable(() -> props.mail() != null && props.mail().enabled() ? smtp(props.mail()) : null);
    }

    /** JANUS_SMTP_HOST=log: write emails to the server log instead of sending them. For local demos only. */
    public static final String LOG_ONLY = "log";
    private final boolean logOnly;

    static JavaMailSender smtp(JanusProperties.Mail m) {
        JavaMailSenderImpl s = new JavaMailSenderImpl();
        s.setHost(m.host());
        s.setPort(m.port());
        if (m.username() != null && !m.username().isBlank()) {
            s.setUsername(m.username());
            s.setPassword(m.password());
        }
        Properties p = s.getJavaMailProperties();
        p.put("mail.smtp.auth", String.valueOf(m.username() != null && !m.username().isBlank()));
        p.put("mail.smtp.starttls.enable", String.valueOf(m.starttls()));
        p.put("mail.smtp.starttls.required", String.valueOf(m.starttls()));
        p.put("mail.smtp.connectiontimeout", "10000");
        p.put("mail.smtp.timeout", "10000");
        p.put("mail.smtp.writetimeout", "10000");
        return s;
    }

    public boolean enabled() {
        return sender != null || logOnly;
    }

    /** Queues the email to go out when the current transaction commits (or now, outside a transaction). */
    public void send(Email email) {
        if (email.to() == null || email.to().isBlank()) return;
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    deliver(email);
                }
            });
        } else {
            deliver(email);
        }
    }

    void deliver(Email email) {
        if (logOnly) {
            log.info("Email (not sent, JANUS_SMTP_HOST=log) to {}: {}\n{}", email.to(), email.subject(), email.text());
            record(email, "SENT", "Written to the server log, not sent");
            return;
        }
        if (sender == null) {
            record(email, "SKIPPED", "Email is not configured");
            return;
        }
        try {
            MimeMessage msg = sender.createMimeMessage();
            MimeMessageHelper h = new MimeMessageHelper(msg, true, "UTF-8");
            h.setFrom(new InternetAddress(props.mail().from()));
            h.setTo(email.to());
            h.setSubject(email.subject());
            h.setText(email.text(), email.html());
            sender.send(msg);
            record(email, "SENT", null);
        } catch (Exception e) {
            log.warn("Could not send {} email to {}: {}", email.template(), email.to(), e.getMessage());
            record(email, "FAILED", e.getMessage());
        }
    }

    private void record(Email email, String status, String error) {
        db.sql("INSERT INTO email_log (to_address, template, subject, status, error) VALUES (?, ?, ?, ?, ?)")
                .params(email.to(), email.template(), email.subject(), status,
                        error == null ? null : error.length() > 500 ? error.substring(0, 500) : error).update();
    }
}
