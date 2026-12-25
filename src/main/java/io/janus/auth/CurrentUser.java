package io.janus.auth;

import io.janus.common.ApiException;
import io.janus.common.Audit.Actor;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
public class CurrentUser {

    private final Directory directory;

    public CurrentUser(Directory directory) {
        this.directory = directory;
    }

    public UUID id() {
        UUID id = Sessions.currentIdentityId();
        if (id == null) throw new ApiException(HttpStatus.UNAUTHORIZED, "UNAUTHENTICATED", "Sign in first");
        return id;
    }

    public Identity identity() {
        return directory.get(id());
    }

    public Actor actor() {
        Identity i = identity();
        return new Actor(i.id(), i.username());
    }
}
