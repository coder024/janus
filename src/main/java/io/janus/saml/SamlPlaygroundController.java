package io.janus.saml;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.util.HtmlUtils;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

/**
 * A tiny SAML service provider for trying SAML sign-in: it receives the assertion, checks the signature
 * against Janus's own certificate and the audience, and shows what an application would receive.
 * Only used by the "SAML Playground" demo application.
 */
@RestController
public class SamlPlaygroundController {

    private final Saml saml;
    private final SamlKeys keys;

    public SamlPlaygroundController(Saml saml, SamlKeys keys) {
        this.saml = saml;
        this.keys = keys;
    }

    public static String entityId(String base) {
        return base + "/saml2/playground";
    }

    @PostMapping("/saml2/playground/acs")
    public void acs(@RequestParam("SAMLResponse") String samlResponse, HttpServletResponse res) throws IOException {
        StringBuilder rows = new StringBuilder();
        String verdict;
        String raw = "";
        try {
            Document doc = Saml.parse(Base64.getMimeDecoder().decode(samlResponse));
            Element assertion = (Element) doc.getElementsByTagNameNS(Saml.ASSERTION, "Assertion").item(0);
            doc.getDocumentElement().setIdAttribute("ID", true);
            assertion.setIdAttribute("ID", true);
            boolean valid = true;
            NodeList sigs = doc.getElementsByTagNameNS(Saml.DSIG, "Signature");
            for (int i = 0; i < sigs.getLength(); i++) {
                DOMValidateContext ctx = new DOMValidateContext(keys.active().certificate().getPublicKey(), sigs.item(i));
                ctx.setProperty("org.jcp.xml.dsig.secureValidation", Boolean.TRUE);
                XMLSignature sig = XMLSignatureFactory.getInstance("DOM").unmarshalXMLSignature(ctx);
                valid &= sig.validate(ctx);
            }
            String audience = text(doc, "Audience");
            String notAfter = ((Element) doc.getElementsByTagNameNS(Saml.ASSERTION, "Conditions").item(0)).getAttribute("NotOnOrAfter");
            boolean fresh = Instant.parse(notAfter).isAfter(Instant.now());
            boolean ours = entityId(saml.base()).equals(audience);
            verdict = valid && fresh && ours ? "Signature valid, audience matches, not expired: an application would accept this."
                    : "Rejected: " + (!valid ? "signature invalid. " : "") + (!ours ? "wrong audience. " : "") + (!fresh ? "expired." : "");
            row(rows, "Signatures", sigs.getLength() + (sigs.getLength() == 1 ? " (" : " (response and assertion, ") + "RSA-SHA256)");
            row(rows, "Issuer", text(doc, "Issuer"));
            row(rows, "NameID", text(doc, "NameID"));
            row(rows, "Audience", audience);
            row(rows, "Authentication", text(doc, "AuthnContextClassRef"));
            row(rows, "Valid until", notAfter);
            NodeList attrs = doc.getElementsByTagNameNS(Saml.ASSERTION, "Attribute");
            for (int i = 0; i < attrs.getLength(); i++) {
                Element a = (Element) attrs.item(i);
                NodeList values = a.getElementsByTagNameNS(Saml.ASSERTION, "AttributeValue");
                StringBuilder v = new StringBuilder();
                for (int j = 0; j < values.getLength(); j++) v.append(j > 0 ? ", " : "").append(values.item(j).getTextContent());
                row(rows, "Attribute: " + a.getAttribute("Name"), v.isEmpty() ? "(none)" : v.toString());
            }
            raw = "<details><summary>Raw SAMLResponse XML</summary><pre>"
                    + HtmlUtils.htmlEscape(new String(Base64.getMimeDecoder().decode(samlResponse), StandardCharsets.UTF_8)) + "</pre></details>";
        } catch (Exception e) {
            verdict = "Rejected: this isn't a SAML response Janus issued.";
        }
        res.setContentType(MediaType.TEXT_HTML_VALUE);
        res.setCharacterEncoding("UTF-8");
        res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'");
        res.getWriter().write("""
                <!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
                <title>SAML Playground</title><style>
                body{font-family:"Public Sans",system-ui,sans-serif;background:#eef1f4;color:#172026;margin:0;padding:40px 20px}
                main{max-width:860px;margin:0 auto;background:#fff;border:1px solid #d5dbe0;border-radius:8px;padding:28px}
                h1{font-size:1.4rem;margin:0 0 6px}p.v{padding:10px 12px;border-radius:6px;background:%s;margin:14px 0 20px}
                table{border-collapse:collapse;width:100%%;font-size:14px}td{padding:7px 8px;border-bottom:1px solid #e7ebee;vertical-align:top}
                td:first-child{color:#46525c;white-space:nowrap;width:12rem}code,pre{font-family:"IBM Plex Mono",ui-monospace,monospace;font-size:12.5px}
                pre{white-space:pre-wrap;word-break:break-all;background:#f6f8f9;padding:12px;border-radius:6px}a{color:#0b6e69;font-weight:600}
                details{margin-top:18px}</style></head><body><main>
                <h1>SAML Playground</h1><p style="color:#46525c;margin:0">What a SAML application received from Janus when you signed in.</p>
                <p class="v">%s</p><table>%s</table>%s<p style="margin-top:20px"><a href="/">Back to My Access</a></p></main></body></html>
                """.formatted(verdict.startsWith("Signature valid") ? "#eef7f1" : "#fbefee", HtmlUtils.htmlEscape(verdict), rows, raw));
    }

    static String text(Document doc, String name) {
        NodeList l = doc.getElementsByTagNameNS(Saml.ASSERTION, name);
        return l.getLength() == 0 ? "" : l.item(0).getTextContent();
    }

    static void row(StringBuilder b, String k, String v) {
        b.append("<tr><td>").append(HtmlUtils.htmlEscape(k)).append("</td><td><code>").append(HtmlUtils.htmlEscape(v)).append("</code></td></tr>");
    }
}
