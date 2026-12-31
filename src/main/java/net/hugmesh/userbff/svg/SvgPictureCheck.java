package net.hugmesh.userbff.svg;

import java.util.Locale;
import java.util.Set;
import org.w3c.dom.Element;
import org.w3c.dom.NamedNodeMap;
import org.w3c.dom.Node;

/**
 * Whether an SVG is only a drawing. A finished sticker needs filters, styles and lettering, which the sanitizer for
 * single parts takes out, so this one changes nothing: it accepts the whole picture or refuses it. Refused is anything
 * that runs, loads or links: scripts, event attributes, other documents, pictures and addresses outside the file.
 */
public final class SvgPictureCheck {

    private static final Set<String> ELEMENTS = Set.of(
            "svg", "g", "path", "rect", "circle", "ellipse", "line", "polyline", "polygon", "defs", "title", "desc",
            "lineargradient", "radialgradient", "stop", "style", "text", "tspan", "clippath", "mask", "filter",
            "feblend", "fecolormatrix", "fecomponenttransfer", "fecomposite", "fedropshadow", "feflood", "fefunca",
            "fefuncb", "fefuncg", "fefuncr", "fegaussianblur", "femerge", "femergenode", "femorphology", "feoffset");

    private SvgPictureCheck() {}

    public static boolean isOnlyADrawing(String svg) {
        try {
            Element root = SvgSanitizerService.parseHardened(svg).getDocumentElement();
            return "svg".equals(name(root)) && allowed(root);
        } catch (SvgSanitizerService.InvalidSvgException e) {
            return false;
        }
    }

    private static boolean allowed(Element el) {
        if (!ELEMENTS.contains(name(el)) || ("style".equals(name(el)) && !staysInside(el.getTextContent()))) {
            return false;
        }
        NamedNodeMap attrs = el.getAttributes();
        for (int i = 0; i < attrs.getLength(); i++) {
            String attr = name(attrs.item(i));
            if (attr.startsWith("on") || attr.equals("href") || attr.equals("src") || attr.equals("base")
                    || !staysInside(attrs.item(i).getNodeValue())) {
                return false;
            }
        }
        for (Node child = el.getFirstChild(); child != null; child = child.getNextSibling()) {
            boolean text = child.getNodeType() == Node.TEXT_NODE || child.getNodeType() == Node.CDATA_SECTION_NODE
                    || child.getNodeType() == Node.COMMENT_NODE;
            if (!text && !(child instanceof Element inner && allowed(inner))) {
                return false;
            }
        }
        return true;
    }

    /** No address but one inside the file, {@code url(#name)}. A backslash could spell one that is not seen here. */
    private static boolean staysInside(String css) {
        String flat = css.toLowerCase(Locale.ROOT).replaceAll("\\s+", "");
        return flat.indexOf('\\') < 0 && !flat.contains("@import") && !flat.contains("image-set(")
                && !flat.contains("javascript:") && !flat.replaceAll("url\\([\"']?#", "").contains("url(");
    }

    private static String name(Node n) {
        return (n.getLocalName() != null ? n.getLocalName() : n.getNodeName()).toLowerCase(Locale.ROOT);
    }
}
