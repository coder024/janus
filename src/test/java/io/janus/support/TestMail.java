package io.janus.support;

import jakarta.mail.MessagingException;
import jakarta.mail.internet.MimeMessage;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Replaces SMTP in tests: every email Janus sends is kept in memory. */
@TestConfiguration(proxyBeanMethods = false)
public class TestMail {

    public static final List<MimeMessage> SENT = new CopyOnWriteArrayList<>();

    @Bean
    JavaMailSender capturingMailSender() {
        return new JavaMailSenderImpl() {
            @Override
            public void send(MimeMessage... messages) {
                for (MimeMessage m : messages) {
                    try {
                        m.saveChanges();
                    } catch (MessagingException e) {
                        throw new IllegalStateException(e);
                    }
                    SENT.add(m);
                }
            }
        };
    }

    /** The plain-text body of the latest email to this address. */
    public static String lastTo(String address) {
        for (int i = SENT.size() - 1; i >= 0; i--) {
            try {
                MimeMessage m = SENT.get(i);
                if (m.getAllRecipients()[0].toString().equalsIgnoreCase(address)) return m.getSubject() + "\n" + text(m.getContent());
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
        return null;
    }

    static String text(Object content) throws Exception {
        if (content instanceof String s) return s;
        if (content instanceof jakarta.mail.Multipart mp) {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < mp.getCount(); i++) {
                var part = mp.getBodyPart(i);
                if (part.isMimeType("text/plain")) b.append(part.getContent());
                else if (part.getContent() instanceof jakarta.mail.Multipart inner) b.append(text(inner));
            }
            return b.toString();
        }
        return "";
    }
}
