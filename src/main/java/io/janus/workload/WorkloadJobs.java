package io.janus.workload;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** Ends scope grants past their end date, so they stop being requestable. */
@Component
@ConditionalOnProperty(name = "janus.jobs-enabled", havingValue = "true", matchIfMissing = true)
public class WorkloadJobs {

    private final Workloads workloads;

    public WorkloadJobs(Workloads workloads) {
        this.workloads = workloads;
    }

    @Scheduled(fixedDelayString = "PT10M", initialDelayString = "PT1M")
    public void expireGrants() {
        workloads.expireGrants();
    }
}
