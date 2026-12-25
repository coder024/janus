package io.janus.saml;

import io.janus.catalog.Catalog;
import io.janus.catalog.Grants;
import io.janus.common.ApiException;
import io.janus.common.Audit;
import io.janus.common.Audit.Actor;
import io.janus.common.JanusProperties;
import io.janus.identity.Directory;
import io.janus.identity.Identity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.XMLConstants;
import javax.xml.crypto.dsig.CanonicalizationMethod;
import javax.xml.crypto.dsig.DigestMethod;
import javax.xml.crypto.dsig.Reference;
import javax.xml.crypto.dsig.SignatureMethod;
import javax.xml.crypto.dsig.SignedInfo;
import javax.xml.crypto.dsig.Transform;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.OutputKeys;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.zip.Inflater;

/**
 * SAML 2.0 identity provider (Web Browser SSO profile): metadata, AuthnRequests over HTTP-Redirect and
 * HTTP-POST, and signed Responses delivered with HTTP-POST.
 *
 * Requests are only honoured from registered service providers, and responses only go to the assertion
 * consumer URL registered for that provider - a request can't redirect an assertion elsewhere. Incoming XML
 * is parsed with DTDs and external entities disabled. The assertion and the response are both signed
 * (RSA-SHA256, exclusive canonicalisation) and valid for 5 minutes.
 */
@Service
public class Saml {

    public static final String PROTOCOL = "urn:oasis:names:tc:SAML:2.0:protocol";
    public static final String ASSERTION = "urn:oasis:names:tc:SAML:2.0:assertion";
    public static final String METADATA = "urn:oasis:names:tc:SAML:2.0:metadata";
    static final String DSIG = "http://www.w3.org/2000/09/xmldsig#";
    static final String POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
    static final String REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
    static final String EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    static final String PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    static final SecureRandom RANDOM = new SecureRandom();

    public record ServiceProvider(UUID appId, String appName, String entityId, String acsUrl, String nameIdFormat) {}

    /** A validated AuthnRequest (or, for IdP-initiated sign-in, none: requestId null). */
    public record Request(UUID appId, String requestId, String relayState) implements java.io.Serializable {}

    private final JdbcClient db;
    private final SamlKeys keys;
    private final Directory directory;
    private final Grants grants;
    private final Catalog catalog;
    private final Audit audit;
    private final JanusProperties props;

    public Saml(JdbcClient db, SamlKeys keys, Directory directory, Grants grants, Catalog catalog, Audit audit, JanusProperties props) {
        this.db = db;
        this.keys = keys;
        this.directory = directory;
        this.grants = grants;
        this.catalog = catalog;
        this.audit = audit;
        this.props = props;
    }

    public String base() {
        return props.issuer().replaceAll("/+$", "");
    }

    public String entityId() {
        return base() + "/saml2/metadata";
    }

    public String ssoUrl() {
        return base() + "/saml2/sso";
    }

    // ------------------------------------------------------------------ service providers
    public Optional<ServiceProvider> sp(UUID appId) {
        return db.sql("""
                SELECT s.app_id, a.name, s.entity_id, s.acs_url, s.name_id_format FROM saml_service_providers s
                  JOIN applications a ON a.id = s.app_id WHERE s.app_id = ?
                """).param(appId).query((rs, i) -> new ServiceProvider(rs.getObject(1, UUID.class), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getString(5))).optional();
    }

    Optional<ServiceProvider> spByEntityId(String entityId) {
        return db.sql("SELECT app_id FROM saml_service_providers WHERE entity_id = ?").param(entityId).query(UUID.class).optional().flatMap(this::sp);
    }

    @Transactional
    public ServiceProvider configure(UUID appId, String entityId, String acsUrl, String nameIdFormat, Actor actor) {
        var app = catalog.app(appId);
        if (app.clientId() != null) throw ApiException.conflict("OIDC_APP", app.name() + " signs in with OpenID Connect; an application uses one or the other");
        if (entityId == null || entityId.isBlank()) throw ApiException.badRequest("ENTITY_ID_REQUIRED", "Enter the service provider's entity ID");
        checkUrl(acsUrl);
        String fmt = nameIdFormat == null ? "EMAIL" : nameIdFormat;
        if (!List.of("EMAIL", "PERSISTENT").contains(fmt)) throw ApiException.badRequest("INVALID_NAMEID", "NameID format must be EMAIL or PERSISTENT");
        try {
            db.sql("""
                    INSERT INTO saml_service_providers (app_id, entity_id, acs_url, name_id_format) VALUES (?, ?, ?, ?)
                    ON CONFLICT (app_id) DO UPDATE SET entity_id = EXCLUDED.entity_id, acs_url = EXCLUDED.acs_url, name_id_format = EXCLUDED.name_id_format
                    """).params(appId, entityId.strip(), acsUrl.strip(), fmt).update();
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw ApiException.conflict("ENTITY_ID_TAKEN", "Another application already uses that entity ID");
        }
        audit.record(actor, "saml_sp.configured", "application", appId, app.name(), Map.of("entityId", entityId.strip(), "acsUrl", acsUrl.strip()));
        return sp(appId).orElseThrow();
    }

    /** Reads entityID and the HTTP-POST assertion consumer URL from a service provider's metadata XML. */
    public Map<String, String> readMetadata(String xml) {
        Document doc = parse(xml.getBytes(StandardCharsets.UTF_8));
        Element root = doc.getDocumentElement();
        String entityId = root.getAttribute("entityID");
        NodeList acs = doc.getElementsByTagNameNS(METADATA, "AssertionConsumerService");
        String url = null;
        for (int i = 0; i < acs.getLength(); i++) {
            Element e = (Element) acs.item(i);
            if (POST.equals(e.getAttribute("Binding"))) {
                url = e.getAttribute("Location");
                break;
            }
        }
        if (entityId.isBlank() || url == null) throw ApiException.badRequest("INVALID_METADATA", "The metadata needs an entityID and an HTTP-POST AssertionConsumerService");
        return Map.of("entityId", entityId, "acsUrl", url);
    }

    static void checkUrl(String url) {
        try {
            URI u = URI.create(url);
            boolean local = "localhost".equals(u.getHost()) || "127.0.0.1".equals(u.getHost());
            if (u.getHost() == null || !("https".equals(u.getScheme()) || "http".equals(u.getScheme()) && local)) throw new IllegalArgumentException();
        } catch (RuntimeException e) {
            throw ApiException.badRequest("INVALID_ACS", "The assertion consumer URL must be an https URL");
        }
    }

    // ------------------------------------------------------------------ requests
    /** Decodes and checks an AuthnRequest. deflated: HTTP-Redirect binding (raw DEFLATE), otherwise HTTP-POST. */
    public Request readRequest(String samlRequest, String relayState, boolean deflated) {
        byte[] raw;
        try {
            raw = Base64.getMimeDecoder().decode(samlRequest);
            if (deflated) raw = inflate(raw);
        } catch (RuntimeException e) {
            throw bad("The SAML request isn't valid base64" + (deflated ? "/DEFLATE" : ""));
        }
        Document doc = parse(raw);
        Element root = doc.getDocumentElement();
        if (!PROTOCOL.equals(root.getNamespaceURI()) || !"AuthnRequest".equals(root.getLocalName())) throw bad("Expected a SAML AuthnRequest");
        String id = root.getAttribute("ID");
        if (id.isBlank() || id.length() > 256) throw bad("The AuthnRequest has no ID");
        NodeList issuers = root.getElementsByTagNameNS(ASSERTION, "Issuer");
        if (issuers.getLength() == 0) throw bad("The AuthnRequest has no Issuer");
        String issuer = issuers.item(0).getTextContent().strip();
        ServiceProvider sp = spByEntityId(issuer).orElseThrow(() -> bad("Unknown service provider: " + issuer));
        String acs = root.getAttribute("AssertionConsumerServiceURL");
        if (!acs.isBlank() && !acs.equals(sp.acsUrl())) throw bad("The request's AssertionConsumerServiceURL isn't the one registered for " + sp.appName());
        String binding = root.getAttribute("ProtocolBinding");
        if (!binding.isBlank() && !POST.equals(binding)) throw bad("Only the HTTP-POST binding is supported for responses");
        if (relayState != null && relayState.length() > 80 * 1024) throw bad("RelayState is too long");
        return new Request(sp.appId(), id, relayState);
    }

    static byte[] inflate(byte[] in) {
        Inflater inflater = new Inflater(true);
        inflater.setInput(in);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        try {
            while (!inflater.finished()) {
                int n = inflater.inflate(buf);
                if (n == 0 && (inflater.needsInput() || inflater.needsDictionary())) break;
                out.write(buf, 0, n);
                if (out.size() > 200_000) throw new IllegalArgumentException("Too large");
            }
        } catch (java.util.zip.DataFormatException e) {
            throw new IllegalArgumentException(e);
        } finally {
            inflater.end();
        }
        return out.toByteArray();
    }

    /** XML parsing hardened against XXE, entity expansion and external resources. */
    static Document parse(byte[] xml) {
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            f.setFeature("http://xml.org/sax/features/external-general-entities", false);
            f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setXIncludeAware(false);
            f.setExpandEntityReferences(false);
            DocumentBuilder b = f.newDocumentBuilder();
            b.setErrorHandler(null);
            return b.parse(new ByteArrayInputStream(xml));
        } catch (Exception e) {
            throw bad("The SAML message isn't valid XML");
        }
    }

    static ApiException bad(String message) {
        return ApiException.badRequest("SAML_REQUEST_INVALID", message);
    }

    // ------------------------------------------------------------------ responses
    /** A signed SAML Response for this person, to this service provider. */
    public String response(ServiceProvider sp, Identity who, String inResponseTo, List<String> factors, String sessionIndex) {
        try {
            Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
            String responseId = "_" + hex(), assertionId = "_" + hex();
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            Document doc = f.newDocumentBuilder().newDocument();

            Element response = doc.createElementNS(PROTOCOL, "samlp:Response");
            // Namespace declarations must exist as attributes before signing: canonicalisation only sees attributes.
            response.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:samlp", PROTOCOL);
            response.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:saml", ASSERTION);
            response.setAttribute("ID", responseId);
            response.setIdAttribute("ID", true);
            response.setAttribute("Version", "2.0");
            response.setAttribute("IssueInstant", now.toString());
            response.setAttribute("Destination", sp.acsUrl());
            if (inResponseTo != null) response.setAttribute("InResponseTo", inResponseTo);
            doc.appendChild(response);
            Element responseIssuer = text(doc, response, "saml:Issuer", entityId());
            Element status = el(doc, response, PROTOCOL, "samlp:Status");
            el(doc, status, PROTOCOL, "samlp:StatusCode").setAttribute("Value", "urn:oasis:names:tc:SAML:2.0:status:Success");

            Element assertion = el(doc, response, ASSERTION, "saml:Assertion");
            assertion.setAttributeNS(XMLConstants.XMLNS_ATTRIBUTE_NS_URI, "xmlns:saml", ASSERTION);
            assertion.setAttribute("ID", assertionId);
            assertion.setIdAttribute("ID", true);
            assertion.setAttribute("Version", "2.0");
            assertion.setAttribute("IssueInstant", now.toString());
            text(doc, assertion, "saml:Issuer", entityId());
            Element subject = el(doc, assertion, ASSERTION, "saml:Subject");
            boolean persistent = "PERSISTENT".equals(sp.nameIdFormat());
            Element nameId = text(doc, subject, "saml:NameID", persistent ? who.id().toString() : who.username());
            nameId.setAttribute("Format", persistent ? PERSISTENT : EMAIL);
            Element confirmation = el(doc, subject, ASSERTION, "saml:SubjectConfirmation");
            confirmation.setAttribute("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer");
            Element data = el(doc, confirmation, ASSERTION, "saml:SubjectConfirmationData");
            data.setAttribute("NotOnOrAfter", now.plus(Duration.ofMinutes(5)).toString());
            data.setAttribute("Recipient", sp.acsUrl());
            if (inResponseTo != null) data.setAttribute("InResponseTo", inResponseTo);
            Element conditions = el(doc, assertion, ASSERTION, "saml:Conditions");
            conditions.setAttribute("NotBefore", now.minus(Duration.ofSeconds(30)).toString());
            conditions.setAttribute("NotOnOrAfter", now.plus(Duration.ofMinutes(5)).toString());
            text(doc, el(doc, conditions, ASSERTION, "saml:AudienceRestriction"), "saml:Audience", sp.entityId());
            Element authn = el(doc, assertion, ASSERTION, "saml:AuthnStatement");
            authn.setAttribute("AuthnInstant", now.toString());
            authn.setAttribute("SessionIndex", sessionIndex);
            boolean mfa = factors.stream().anyMatch(io.janus.auth.Sessions.MFA_FACTORS::contains);
            text(doc, el(doc, authn, ASSERTION, "saml:AuthnContext"), "saml:AuthnContextClassRef",
                    mfa ? "https://refeds.org/profile/mfa" : "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport");
            Element attrs = el(doc, assertion, ASSERTION, "saml:AttributeStatement");
            attr(doc, attrs, "email", List.of(who.username()));
            attr(doc, attrs, "displayName", List.of(who.displayName()));
            if (who.givenName() != null) attr(doc, attrs, "firstName", List.of(who.givenName()));
            if (who.familyName() != null) attr(doc, attrs, "lastName", List.of(who.familyName()));
            if (who.department() != null) attr(doc, attrs, "department", List.of(who.department()));
            attr(doc, attrs, "groups", directory.groupNamesOf(who.id()));
            attr(doc, attrs, "roles", grants.activeFor(who.id()).stream().filter(g -> g.appId().equals(sp.appId())).map(Grants.Grant::entitlementValue).toList());

            SamlKeys.SigningKey key = keys.active();
            sign(assertion, (Element) assertion.getElementsByTagNameNS(ASSERTION, "Subject").item(0), assertionId, key);
            sign(response, (Element) responseIssuer.getNextSibling(), responseId, key);
            return serialize(doc);
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Could not build the SAML response", e);
        }
    }

    static void sign(Element target, Element before, String id, SamlKeys.SigningKey key) throws Exception {
        XMLSignatureFactory fac = XMLSignatureFactory.getInstance("DOM");
        Reference ref = fac.newReference("#" + id, fac.newDigestMethod(DigestMethod.SHA256, null),
                List.of(fac.newTransform(Transform.ENVELOPED, (TransformParameterSpec) null),
                        fac.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)), null, null);
        SignedInfo si = fac.newSignedInfo(fac.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
                fac.newSignatureMethod(SignatureMethod.RSA_SHA256, null), List.of(ref));
        KeyInfoFactory kif = fac.getKeyInfoFactory();
        var keyInfo = kif.newKeyInfo(List.of(kif.newX509Data(List.of(key.certificate()))));
        DOMSignContext ctx = new DOMSignContext(key.privateKey(), target, before);
        ctx.setDefaultNamespacePrefix("ds");
        fac.newXMLSignature(si, keyInfo).sign(ctx);
    }

    // ------------------------------------------------------------------ metadata
    public String metadata() {
        try {
            DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            Document doc = f.newDocumentBuilder().newDocument();
            Element ed = doc.createElementNS(METADATA, "md:EntityDescriptor");
            ed.setAttribute("entityID", entityId());
            doc.appendChild(ed);
            Element idp = el(doc, ed, METADATA, "md:IDPSSODescriptor");
            idp.setAttribute("protocolSupportEnumeration", PROTOCOL);
            idp.setAttribute("WantAuthnRequestsSigned", "false");
            Element kd = el(doc, idp, METADATA, "md:KeyDescriptor");
            kd.setAttribute("use", "signing");
            Element ki = el(doc, kd, DSIG, "ds:KeyInfo");
            Element x509 = el(doc, el(doc, ki, DSIG, "ds:X509Data"), DSIG, "ds:X509Certificate");
            x509.setTextContent(Base64.getEncoder().encodeToString(keys.active().certificate().getEncoded()));
            el(doc, idp, METADATA, "md:NameIDFormat").setTextContent(EMAIL);
            el(doc, idp, METADATA, "md:NameIDFormat").setTextContent(PERSISTENT);
            for (String binding : List.of(REDIRECT, POST)) {
                Element sso = el(doc, idp, METADATA, "md:SingleSignOnService");
                sso.setAttribute("Binding", binding);
                sso.setAttribute("Location", ssoUrl());
            }
            return serialize(doc);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    public String certificatePem() {
        try {
            return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(keys.active().certificate().getEncoded())
                    + "\n-----END CERTIFICATE-----\n";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ------------------------------------------------------------------ helpers
    static Element el(Document doc, Element parent, String ns, String name) {
        Element e = doc.createElementNS(ns, name);
        parent.appendChild(e);
        return e;
    }

    static Element text(Document doc, Element parent, String name, String value) {
        Element e = el(doc, parent, ASSERTION, name);
        e.setTextContent(value);
        return e;
    }

    static void attr(Document doc, Element statement, String name, List<String> values) {
        Element a = el(doc, statement, ASSERTION, "saml:Attribute");
        a.setAttribute("Name", name);
        a.setAttribute("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic");
        for (String v : values) text(doc, a, "saml:AttributeValue", v);
    }

    static String serialize(Document doc) throws Exception {
        var t = TransformerFactory.newInstance().newTransformer();
        t.setOutputProperty(OutputKeys.OMIT_XML_DECLARATION, "no");
        t.setOutputProperty(OutputKeys.INDENT, "no");
        StringWriter w = new StringWriter();
        t.transform(new DOMSource(doc), new StreamResult(w));
        return w.toString();
    }

    static String hex() {
        byte[] b = new byte[20];
        RANDOM.nextBytes(b);
        return HexFormat.of().formatHex(b);
    }
}
