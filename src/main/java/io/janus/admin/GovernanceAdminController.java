package io.janus.admin;

import io.janus.auth.CurrentUser;
import io.janus.governance.Certifications;
import io.janus.governance.Requests;
import io.janus.governance.SeparationOfDuties;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/admin")
public class GovernanceAdminController {

    private final Requests requests;
    private final Certifications certifications;
    private final SeparationOfDuties sod;
    private final CurrentUser me;

    public GovernanceAdminController(Requests requests, Certifications certifications, SeparationOfDuties sod, CurrentUser me) {
        this.requests = requests;
        this.certifications = certifications;
        this.sod = sod;
        this.me = me;
    }

    @GetMapping("/requests")
    public List<Requests.Request> requests(@RequestParam(required = false) String status) {
        return requests.all(status);
    }

    @GetMapping("/campaigns")
    public List<Certifications.Campaign> campaigns() {
        return certifications.campaigns();
    }

    public record CampaignDetail(Certifications.Campaign campaign, List<Certifications.Item> items) {}

    @GetMapping("/campaigns/{id}")
    public CampaignDetail campaign(@PathVariable UUID id) {
        return new CampaignDetail(certifications.campaign(id), certifications.items(id, null));
    }

    public record CreateCampaign(@NotBlank String name, @NotBlank String reviewer, UUID appId, int dueInDays, Boolean revokeOnClose) {}

    @PostMapping("/campaigns")
    public Certifications.Campaign createCampaign(@Valid @RequestBody CreateCampaign b) {
        return certifications.create(b.name(), b.reviewer(), b.appId(), b.dueInDays() == 0 ? 14 : b.dueInDays(),
                b.revokeOnClose() == null || b.revokeOnClose(), me.actor());
    }

    @PostMapping("/campaigns/{id}/close")
    public Certifications.Campaign close(@PathVariable UUID id) {
        return certifications.close(id, me.actor());
    }

    @GetMapping("/sod")
    public Map<String, Object> sod() {
        return Map.of("policies", sod.policies(), "violations", sod.violations());
    }

    public record CreateSod(@NotBlank String name, String description, @NotNull UUID entitlementA, @NotNull UUID entitlementB, String enforcement) {}

    @PostMapping("/sod")
    public SeparationOfDuties.Policy createSod(@Valid @RequestBody CreateSod b) {
        return sod.create(b.name(), b.description(), b.entitlementA(), b.entitlementB(), b.enforcement() == null ? "BLOCK" : b.enforcement(), me.actor());
    }

    @DeleteMapping("/sod/{id}")
    public Map<String, Object> deleteSod(@PathVariable UUID id) {
        sod.delete(id, me.actor());
        return Map.of("deleted", true);
    }
}
