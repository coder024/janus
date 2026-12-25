package io.janus.mail;

import io.janus.common.JanusProperties;
import org.springframework.stereotype.Component;
import org.springframework.web.util.HtmlUtils;

/** The emails Janus sends. Plain text plus a simple HTML version; short, with one action each. */
@Component
public class Emails {

    private final JanusProperties props;

    public Emails(JanusProperties props) {
        this.props = props;
    }

    String base() {
        return props.issuer().replaceAll("/+$", "");
    }

    String org() {
        return props.orgName() == null || props.orgName().isBlank() ? "your organisation" : props.orgName();
    }

    public Mailer.Email activation(String to, String name, String link) {
        return email(to, "ACTIVATION", "Set up your " + org() + " account",
                "Hi " + name + ",\n\nYour " + org() + " account is ready. Choose a password to start using it:",
                link, "Set up my account",
                "The link works once and expires in 7 days. If you weren't expecting this, you can ignore it.");
    }

    public Mailer.Email passwordReset(String to, String name, String link) {
        return email(to, "PASSWORD_RESET", "Reset your " + org() + " password",
                "Hi " + name + ",\n\nSomeone asked to reset the password for " + to + ". If it was you, choose a new one:",
                link, "Reset my password",
                "The link works once and expires in 1 hour. If you didn't ask for this, ignore this email: your password hasn't changed.");
    }

    public Mailer.Email approvalWaiting(String to, String approver, String who, String access, String reason) {
        return email(to, "APPROVAL_WAITING", who + " is asking for " + access,
                "Hi " + approver + ",\n\n" + who + " is asking for " + access + ".\n\nTheir reason: \"" + reason + "\"",
                base() + "/approvals", "Review the request", "Nothing changes until you approve it.");
    }

    public Mailer.Email requestDecided(String to, String name, String access, boolean approved, String comment) {
        String what = approved ? "approved" : "denied";
        return email(to, approved ? "REQUEST_APPROVED" : "REQUEST_DENIED", "Your request for " + access + " was " + what,
                "Hi " + name + ",\n\nYour request for " + access + " was " + what + "."
                        + (comment == null || comment.isBlank() ? "" : "\n\nComment: \"" + comment + "\""),
                base() + "/requests", "See your requests", approved ? "You can use it now." : "");
    }

    public Mailer.Email reviewAssigned(String to, String name, String campaign, int items, String due) {
        return email(to, "REVIEW_ASSIGNED", "Access review: " + items + (items == 1 ? " item needs" : " items need") + " your decision",
                "Hi " + name + ",\n\n\"" + campaign + "\" has started. Please confirm whether " + items
                        + (items == 1 ? " person still needs their" : " people still need their") + " access by " + due + ".",
                base() + "/reviews", "Start reviewing", "Access nobody reviews is removed when the review closes.");
    }

    public Mailer.Email test(io.janus.identity.Identity who) {
        return email(who.username(), "TEST", "Janus can send email",
                "Hi " + who.displayName() + ",\n\nThis is a test from Janus. If you're reading it, email delivery works.",
                base(), "Open Janus", "You asked for this test from Settings.");
    }

    private Mailer.Email email(String to, String template, String subject, String intro, String link, String action, String footer) {
        String text = intro + "\n\n" + link + "\n\n" + footer + "\n\n" + org() + " (sent by Janus)";
        String html = """
                <div style="font-family:-apple-system,Segoe UI,Helvetica,Arial,sans-serif;max-width:520px;color:#172026;line-height:1.5">
                <p>%s</p>
                <p><a href="%s" style="display:inline-block;background:#0b6e69;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none;font-weight:600">%s</a></p>
                <p style="color:#46525c;font-size:14px">%s</p>
                <p style="color:#6b7680;font-size:13px">%s (sent by Janus)</p>
                </div>""".formatted(HtmlUtils.htmlEscape(intro).replace("\n", "<br>"), HtmlUtils.htmlEscape(link),
                HtmlUtils.htmlEscape(action), HtmlUtils.htmlEscape(footer), HtmlUtils.htmlEscape(org()));
        return new Mailer.Email(to, template, subject, text, html);
    }
}
