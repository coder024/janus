package io.janus.admin;

import io.janus.access.ConditionalAccess;
import io.janus.access.Risk;
import io.janus.auth.CurrentUser;
import io.janus.catalog.Catalog;
import io.janus.common.ApiException;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import io.janus.lifecycle.BirthrightRules;
import io.janus.lifecycle.HrImport;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Conditional Access, named locations, birthright rules and the HR import. */
@RestController
@RequestMapping("/api/admin")
public class PolicyAdminController {

    private final ConditionalAccess ca;
    private final BirthrightRules rules;
    private final HrImport hr;
    private final Directory directory;
    private final Catalog catalog;
    private final CurrentUser me;

    public PolicyAdminController(ConditionalAccess ca, BirthrightRules rules, HrImport hr, Directory directory, Catalog catalog, CurrentUser me) {
        this.ca = ca;
        this.rules = rules;
        this.hr = hr;
        this.directory = directory;
        this.catalog = catalog;
        this.me = me;
    }

    // ------------------------------------------------------------------ Conditional Access
    @GetMapping("/policies")
    public List<ConditionalAccess.Policy> policies() {
        return ca.policies();
    }

    public record SavePolicy(@NotBlank String name, String description, @NotBlank String state,
                             @NotNull ConditionalAccess.Conditions conditions, @NotBlank String grantControl) {}

    @PostMapping("/policies")
    public ConditionalAccess.Policy create(@Valid @RequestBody SavePolicy b) {
        return ca.save(null, b.name(), b.description(), b.state(), b.conditions(), b.grantControl(), me.actor());
    }

    @PutMapping("/policies/{id}")
    public ConditionalAccess.Policy update(@PathVariable UUID id, @Valid @RequestBody SavePolicy b) {
        return ca.save(id, b.name(), b.description(), b.state(), b.conditions(), b.grantControl(), me.actor());
    }

    @DeleteMapping("/policies/{id}")
    public Map<String, Object> delete(@PathVariable UUID id) {
        ca.delete(id, me.actor());
        return Map.of("deleted", true);
    }

    public record WhatIf(@NotNull UUID identityId, UUID appId, String ip, String risk) {}

    /** Evaluates every policy for a hypothetical sign-in without signing anyone in. */
    @PostMapping("/policies/what-if")
    public ConditionalAccess.Result whatIf(@Valid @RequestBody WhatIf b) {
        Identity i = directory.get(b.identityId());
        Catalog.Application app = b.appId() == null ? null : catalog.app(b.appId());
        Risk.Level risk;
        try {
            risk = b.risk() == null || b.risk().isBlank() ? Risk.Level.LOW : Risk.Level.valueOf(b.risk());
        } catch (IllegalArgumentException e) {
            throw ApiException.badRequest("INVALID_RISK", "Risk must be LOW, MEDIUM or HIGH");
        }
        return ca.evaluate(new ConditionalAccess.Context(i, directory.groupIdsOf(i.id()), app, b.ip(), risk));
    }

    @GetMapping("/locations")
    public List<ConditionalAccess.Location> locations() {
        return ca.locations();
    }

    public record SaveLocation(@NotBlank String name, @NotNull List<String> cidrs, boolean trusted) {}

    @PostMapping("/locations")
    public ConditionalAccess.Location createLocation(@Valid @RequestBody SaveLocation b) {
        return ca.saveLocation(null, b.name(), b.cidrs(), b.trusted(), me.actor());
    }

    @PutMapping("/locations/{id}")
    public ConditionalAccess.Location updateLocation(@PathVariable UUID id, @Valid @RequestBody SaveLocation b) {
        return ca.saveLocation(id, b.name(), b.cidrs(), b.trusted(), me.actor());
    }

    @DeleteMapping("/locations/{id}")
    public Map<String, Object> deleteLocation(@PathVariable UUID id) {
        ca.deleteLocation(id, me.actor());
        return Map.of("deleted", true);
    }

    // ------------------------------------------------------------------ birthright rules
    @GetMapping("/rules")
    public List<BirthrightRules.Rule> rules() {
        return rules.rules();
    }

    public record SaveRule(@NotBlank String name, String description, @NotNull List<BirthrightRules.Condition> conditions,
                           boolean enabled, @NotNull List<UUID> entitlementIds) {}

    @PostMapping("/rules")
    public BirthrightRules.Rule createRule(@Valid @RequestBody SaveRule b) {
        return rules.save(null, b.name(), b.description(), b.conditions(), b.enabled(), b.entitlementIds(), me.actor());
    }

    @PutMapping("/rules/{id}")
    public BirthrightRules.Rule updateRule(@PathVariable UUID id, @Valid @RequestBody SaveRule b) {
        return rules.save(id, b.name(), b.description(), b.conditions(), b.enabled(), b.entitlementIds(), me.actor());
    }

    @DeleteMapping("/rules/{id}")
    public Map<String, Object> deleteRule(@PathVariable UUID id) {
        rules.delete(id, me.actor());
        return Map.of("deleted", true);
    }

    public record Preview(@NotNull List<BirthrightRules.Condition> conditions) {}

    @PostMapping("/rules/preview")
    public Map<String, Object> previewRule(@Valid @RequestBody Preview b) {
        List<Identity> matched = rules.preview(b.conditions());
        return Map.of("count", matched.size(), "sample", matched.stream().limit(10)
                .map(i -> Map.of("id", i.id(), "displayName", i.displayName(), "department", String.valueOf(i.department()))).toList());
    }

    @PostMapping("/rules/apply")
    public BirthrightRules.Outcome applyAll() {
        return rules.reconcileAll(me.actor());
    }

    // ------------------------------------------------------------------ HR import
    @PostMapping("/hr-import/preview")
    public HrImport.Preview previewImport(@RequestParam("file") MultipartFile file, @RequestParam(defaultValue = "false") boolean fullFile) throws IOException {
        return hr.preview(new String(file.getBytes(), StandardCharsets.UTF_8), fullFile);
    }

    @PostMapping("/hr-import/apply")
    public HrImport.Run applyImport(@RequestParam("file") MultipartFile file, @RequestParam(defaultValue = "false") boolean fullFile) throws IOException {
        return hr.apply(new String(file.getBytes(), StandardCharsets.UTF_8), fullFile, file.getOriginalFilename(), me.actor());
    }

    @GetMapping("/hr-import/runs")
    public List<HrImport.RunSummary> runs() {
        return hr.runs();
    }
}
