package io.janus.threat;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** POST /signals/v1/events: security events from connected systems, authenticated by a workload token. */
@RestController
public class IngestController {

    private final EventIngest ingest;

    public IngestController(EventIngest ingest) {
        this.ingest = ingest;
    }

    @PostMapping("/signals/v1/events")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public EventIngest.Result receive(@RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authorization,
                                      @RequestBody EventIngest.Batch batch) {
        String workload = ingest.authenticate(authorization);
        return ingest.ingest(workload, batch);
    }
}
