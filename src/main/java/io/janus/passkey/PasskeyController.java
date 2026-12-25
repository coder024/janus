package io.janus.passkey;

import io.janus.auth.CurrentUser;
import io.janus.auth.SessionController;
import io.janus.auth.Sessions;
import io.janus.auth.SignInFlow;
import io.janus.common.ApiException;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
public class PasskeyController {

    private final Passkeys passkeys;
    private final CurrentUser me;
    private final Directory directory;
    private final Sessions sessions;
    private final SignInFlow flow;
    private final SessionController session;

    public PasskeyController(Passkeys passkeys, CurrentUser me, Directory directory, Sessions sessions, SignInFlow flow, SessionController session) {
        this.passkeys = passkeys;
        this.me = me;
        this.directory = directory;
        this.sessions = sessions;
        this.flow = flow;
        this.session = session;
    }

    // ------------------------------------------------------------------ your passkeys
    @GetMapping("/api/me/passkeys")
    public List<Passkeys.Passkey> mine() {
        return passkeys.list(me.id());
    }

    @PostMapping("/api/me/passkeys/options")
    public Map<String, Object> registrationOptions(HttpServletRequest req) {
        return passkeys.registrationOptions(me.identity(), req);
    }

    public record Register(@Size(max = 100) String name, @NotNull JsonNode credential) {}

    @PostMapping("/api/me/passkeys")
    public Passkeys.Passkey register(@Valid @RequestBody Register body, HttpServletRequest req) {
        return passkeys.register(me.identity(), body.name(), body.credential().toString(), req);
    }

    @DeleteMapping("/api/me/passkeys/{credentialId}")
    public Map<String, Object> remove(@PathVariable String credentialId) {
        Identity i = me.identity();
        if (!passkeys.remove(i.id(), credentialId, me.actor(), i.username())) throw ApiException.notFound("Passkey");
        return Map.of("removed", true);
    }

    // ------------------------------------------------------------------ signing in
    /** Options for "Sign in with a passkey", or, during MFA, for confirming with one of your passkeys. */
    @PostMapping("/api/session/passkey/options")
    public Map<String, Object> signInOptions(HttpServletRequest req) {
        Sessions.Pending p = sessions.pending(req);
        UUID onlyFor = p != null && "MFA".equals(p.stage()) ? p.identityId() : null;
        return passkeys.authenticationOptions(onlyFor, req);
    }

    public record Assertion(@NotNull JsonNode credential) {}

    @PostMapping("/api/session/passkey")
    public SignInFlow.Step signIn(@Valid @RequestBody Assertion body, HttpServletRequest req, HttpServletResponse res) {
        Sessions.Pending p = sessions.pending(req);
        UUID owner = passkeys.authenticate(body.credential().toString(), req);
        Identity identity = directory.get(owner);
        if (p != null && "MFA".equals(p.stage()) && p.identityId().equals(owner)) {
            return session.secondFactorDone(identity, p, "WEBAUTHN", req, res);
        }
        sessions.clearPending(req);
        return flow.proceed(identity, List.of("WEBAUTHN"), req, res);
    }
}
