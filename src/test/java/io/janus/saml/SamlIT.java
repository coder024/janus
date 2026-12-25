package io.janus.saml;

import io.janus.access.ConditionalAccess;
import io.janus.catalog.Catalog;
import io.janus.identity.Identity;
import io.janus.support.Browser;
import io.janus.support.IntegrationTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Deflater;
import java.util.zip.DeflaterOutputStream;

import static org.assertj.core.api.Assertions.assertThat;

/** SAML single sign-on, checked the way a service provider would: signatures verified against the metadata. */
class SamlIT extends IntegrationTest {

    static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";
    @Autowired Saml saml;
    @Autowired ConditionalAccess ca;

    record SamlApp(Catalog.Application app, String entityId, String acs, UUID roleId) {}

    SamlApp samlApp(String sensitivity) {
        Catalog.Application a = catalog.createApp(unique("saml-app"), null, null, null, sensitivity, TEST);
        var role = catalog.createEntitlement(a.id(), "analyst", "Analyst", null, "LOW", true, "MANAGER", null, TEST);
        String entityId = "https://" + a.id() + ".sp.example/saml";
        saml.configure(a.id(), entityId, "https://" + a.id() + ".sp.example/acs", "EMAIL", TEST);
        return new SamlApp(a, entityId, "https://" + a.id() + ".sp.example/acs", role.id());
    }

    static String authnRequest(String id, String issuer, String acs) {
        return """
                <samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                  ID="%s" Version="2.0" IssueInstant="2026-12-21T10:00:00Z" Destination="http://localhost/saml2/sso"
                  ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" %s>
                  <saml:Issuer>%s</saml:Issuer>
                </samlp:AuthnRequest>""".formatted(id, acs == null ? "" : "AssertionConsumerServiceURL=\"" + acs + "\"", issuer);
    }

    static String redirectParam(String xml) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (var d = new DeflaterOutputStream(out, new Deflater(Deflater.DEFAULT_COMPRESSION, true))) {
            d.write(xml.getBytes(StandardCharsets.UTF_8));
        }
        return URLEncoder.encode(Base64.getEncoder().encodeToString(out.toByteArray()), StandardCharsets.UTF_8);
    }

    /** The service provider's side: reads the auto-post form and parses the SAMLResponse. */
    static Document readResponse(Browser.Res page, String acs) throws Exception {
        assertThat(page.status()).as(page.body()).isEqualTo(200);
        assertThat(page.raw().headers().firstValue("Content-Security-Policy").orElseThrow()).contains("form-action " + acs.substring(0, acs.indexOf("/acs")));
        assertThat(page.body()).contains("action=\"" + acs + "\"");
        Matcher m = Pattern.compile("name=\"SAMLResponse\" value=\"([^\"]+)\"").matcher(page.body());
        assertThat(m.find()).isTrue();
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setNamespaceAware(true);
        return f.newDocumentBuilder().parse(new ByteArrayInputStream(Base64.getDecoder().decode(m.group(1))));
    }

    PublicKey metadataKey(Browser b) throws Exception {
        String md = b.get("/saml2/metadata").body();
        Matcher m = Pattern.compile("<ds:X509Certificate>([^<]+)</ds:X509Certificate>").matcher(md);
        assertThat(m.find()).as(md).isTrue();
        X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(Base64.getMimeDecoder().decode(m.group(1))));
        return cert.getPublicKey();
    }

    /** Verifies every signature in the document; returns the IDs of the elements they cover. */
    static List<String> verifySignatures(Document doc, PublicKey key) throws Exception {
        for (Element e : elements(doc, Saml.PROTOCOL, "Response")) e.setIdAttribute("ID", true);
        for (Element e : elements(doc, Saml.ASSERTION, "Assertion")) e.setIdAttribute("ID", true);
        List<String> signed = new ArrayList<>();
        for (Element sig : elements(doc, DSIG, "Signature")) {
            DOMValidateContext ctx = new DOMValidateContext(key, sig);
            ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
            XMLSignature s = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
            if (!s.validate(ctx)) return null;
            signed.add(((Element) sig.getParentNode()).getAttribute("ID"));
        }
        return signed;
    }

    static List<Element> elements(Document doc, String ns, String name) {
        NodeList l = doc.getElementsByTagNameNS(ns, name);
        List<Element> out = new ArrayList<>();
        for (int i = 0; i < l.getLength(); i++) out.add((Element) l.item(i));
        return out;
    }

    static String text(Document doc, String name) {
        return elements(doc, Saml.ASSERTION, name).getFirst().getTextContent();
    }

    @Test
    void spInitiatedSignInReturnsASignedAssertionForTheRightAudience() throws Exception {
        SamlApp app = samlApp("NORMAL");
        Identity who = person("Finance", null);
        grant(who, app.roleId());
        Browser b = browser();

        var r = b.get("/saml2/sso?SAMLRequest=" + redirectParam(authnRequest("_req-1", app.entityId(), app.acs())) + "&RelayState=%2Freports");
        assertThat(r.status()).isEqualTo(302);
        assertThat(r.location()).endsWith("/login");
        assertThat(b.get("/api/session").json().get("appName").asString()).isEqualTo(app.app().name());

        r = b.postJson("/api/session/login", Map.of("username", who.username(), "password", PASSWORD));
        assertThat(r.json().get("redirect").asString()).isEqualTo("/saml2/continue");
        Document doc = readResponse(b.get("/saml2/continue"), app.acs());
        assertThat(b.get("/saml2/continue").location()).isEqualTo("/"); // the request is used up

        Element response = doc.getDocumentElement();
        assertThat(response.getAttribute("InResponseTo")).isEqualTo("_req-1");
        assertThat(response.getAttribute("Destination")).isEqualTo(app.acs());
        assertThat(text(doc, "Audience")).isEqualTo(app.entityId());
        assertThat(text(doc, "NameID")).isEqualTo(who.username());
        assertThat(text(doc, "AuthnContextClassRef")).isEqualTo("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport");
        assertThat(elements(doc, Saml.ASSERTION, "Attribute").stream().filter(a -> a.getAttribute("Name").equals("roles"))
                .findFirst().orElseThrow().getTextContent()).isEqualTo("analyst");

        PublicKey key = metadataKey(b);
        List<String> signed = verifySignatures(doc, key);
        String assertionId = elements(doc, Saml.ASSERTION, "Assertion").getFirst().getAttribute("ID");
        assertThat(signed).containsExactlyInAnyOrder(response.getAttribute("ID"), assertionId);

        // Changing who the assertion is about breaks its signature.
        elements(doc, Saml.ASSERTION, "NameID").getFirst().setTextContent("admin@test.example");
        assertThat(verifySignatures(doc, key)).isNull();

        // With a session, the next SAML request signs straight in (single sign-on), via the HTTP-POST binding too.
        String posted = Base64.getEncoder().encodeToString(authnRequest("_req-2", app.entityId(), null).getBytes(StandardCharsets.UTF_8));
        r = b.postForm("/saml2/sso", Map.of("SAMLRequest", posted));
        assertThat(r.status()).isEqualTo(303);
        Document second = readResponse(b.get(r.location()), app.acs());
        assertThat(second.getDocumentElement().getAttribute("InResponseTo")).isEqualTo("_req-2");
    }

    @Test
    void requestsAreOnlyHonouredForRegisteredProvidersAndTheirOwnAcs() throws Exception {
        SamlApp app = samlApp("NORMAL");
        Browser b = browser();
        assertProblem(b.get("/saml2/sso?SAMLRequest=" + redirectParam(authnRequest("_x", "https://unknown.example", null))), 400, "SAML_REQUEST_INVALID");
        assertProblem(b.get("/saml2/sso?SAMLRequest=" + redirectParam(authnRequest("_x", app.entityId(), "https://attacker.example/acs"))),
                400, "SAML_REQUEST_INVALID");
        String xxe = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>" + authnRequest("_x", "&x;", null);
        assertProblem(b.get("/saml2/sso?SAMLRequest=" + redirectParam(xxe)), 400, "SAML_REQUEST_INVALID");
    }

    @Test
    void assignmentAndConditionalAccessApplyToSamlApps() throws Exception {
        SamlApp app = samlApp("HIGH");
        Identity outsider = person("Finance", null);
        Browser b = signIn(outsider, null);
        var r = b.get("/saml2/idp/" + app.app().id());
        assertThat(r.location()).startsWith("/signin/blocked?reason=not_assigned");

        // A high-sensitivity app under an MFA policy asks for a code, then answers with an MFA assertion.
        ca.save(null, unique("MFA for SAML app"), null, "ON",
                new ConditionalAccess.Conditions(null, null, null, null, "SELECTED", List.of(app.app().id()), "ANY", null), "REQUIRE_MFA", TEST);
        Identity member = person("Finance", null);
        grant(member, app.roleId());
        String secret = enrollMfa(member);
        b = signIn(member, null);
        r = b.get("/saml2/idp/" + app.app().id());
        assertThat(r.location()).endsWith("/login");
        r = b.postJson("/api/session/mfa", Map.of("code", code(secret)));
        assertThat(r.json().get("redirect").asString()).isEqualTo("/saml2/continue");
        Document doc = readResponse(b.get("/saml2/continue"), app.acs());
        assertThat(doc.getDocumentElement().hasAttribute("InResponseTo")).isFalse();
        assertThat(text(doc, "AuthnContextClassRef")).isEqualTo("https://refeds.org/profile/mfa");
    }
}
