package io.janus.auth;

import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.Crypto;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.OptionalLong;
import java.util.UUID;

/** TOTP enrolment and verification. Secrets are encrypted at rest; each code works once. */
@Service
public class Mfa {

    private final JdbcClient db;
    private final Crypto crypto;
    private final Audit audit;
    private final Clock clock;

    public Mfa(JdbcClient db, Crypto crypto, Audit audit, Clock clock) {
        this.db = db;
        this.crypto = crypto;
        this.audit = audit;
        this.clock = clock;
    }

    /** Verifies a code for an enrolled identity, refusing a code (or earlier one) that was already used. */
    @Transactional
    public boolean verify(UUID identityId, String code) {
        var row = db.sql("SELECT mfa_secret, mfa_last_step FROM identities WHERE id = ? FOR UPDATE").param(identityId)
                .query((rs, i) -> new Object[]{rs.getString(1), rs.getObject(2) == null ? null : rs.getLong(2)}).optional();
        if (row.isEmpty() || row.get()[0] == null) return false;
        OptionalLong step = Totp.verify(crypto.decrypt((String) row.get()[0]), code, clock.instant().getEpochSecond());
        if (step.isEmpty()) return false;
        Long last = (Long) row.get()[1];
        if (last != null && step.getAsLong() <= last) return false;
        db.sql("UPDATE identities SET mfa_last_step = ? WHERE id = ?").params(step.getAsLong(), identityId).update();
        return true;
    }

    /** Completes enrolment: the code must match the new secret. */
    @Transactional
    public boolean enroll(UUID identityId, String username, String secret, String code, Actor actor) {
        OptionalLong step = Totp.verify(secret, code, clock.instant().getEpochSecond());
        if (step.isEmpty()) return false;
        db.sql("UPDATE identities SET mfa_secret = ?, mfa_enrolled_at = now(), mfa_last_step = ? WHERE id = ?")
                .params(crypto.encrypt(secret), step.getAsLong(), identityId).update();
        audit.record(actor, "identity.mfa_enrolled", "identity", identityId, username);
        return true;
    }

    @Transactional
    public void reset(UUID identityId, String username, Actor actor) {
        db.sql("UPDATE identities SET mfa_secret = NULL, mfa_enrolled_at = NULL, mfa_last_step = NULL WHERE id = ?").param(identityId).update();
        audit.record(actor, "identity.mfa_reset", "identity", identityId, username);
    }
}
