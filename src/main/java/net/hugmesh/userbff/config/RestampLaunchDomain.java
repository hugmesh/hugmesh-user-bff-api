package net.hugmesh.userbff.config;

import java.util.Set;
import java.util.regex.Pattern;

import net.hugmesh.commons.security.DomainRegistry;

/**
 * The brand this service is launched on, derived from the SAME two properties the runtime
 * {@link DomainRegistry} reads, and whether that derivation may arm the multi-brand
 * cut-over re-stamp ({@code 024-restamp-default-domain.xml}, hugmesh-generator#344).
 *
 * <p>Ported from hugmesh-wiki-bff-api's {@code WikiLaunchDomain}. The target is read out
 * of a real {@link DomainRegistry} rather than re-parsed, so it is exactly the string
 * {@code domainOf()} puts in {@code WHERE domain = ?} (trailing slashes, lower-casing and
 * {@code sanitize()}'s replacement included).
 *
 * <p>Only one configuration arms: exactly ONE {@code issuer=brand} pair, on the issuer this
 * resource server trusts, naming a brand other than {@code default}. Anything else falls
 * back to {@link #FALLBACK_DOMAIN} for the boot log and does NOT arm.
 */
public final class RestampLaunchDomain {

    /** Reported in the boot log when nothing arms. Never published as a target. */
    public static final String FALLBACK_DOMAIN = "hugmesh";

    private static final Pattern SPELLABLE = Pattern.compile("^[a-z0-9-]{1,64}$");

    private RestampLaunchDomain() {
    }

    /** Where the reported domain came from. */
    public enum Source {
        /** The single brand of app.tenancy.issuers, on the trusted issuer. */
        ISSUER_MAPPING,
        /** Nothing armed; {@link #FALLBACK_DOMAIN} is reported. */
        FALLBACK
    }

    /** The outcome: the domain, its source, whether it arms, and why. */
    public record Resolution(String domain, Source source, boolean armsRestamp, String reason) {
    }

    /** True when {@code domain} can be stored in the {@code domain varchar(64)} columns. */
    public static boolean isSpellableAsDomainColumn(final String domain) {
        return domain != null && SPELLABLE.matcher(domain).matches();
    }

    /** Resolve from the raw property values. */
    public static Resolution resolve(final String issuerUri, final String issuersCsv) {
        return resolveFrom(new DomainRegistry(
                issuerUri == null ? "" : issuerUri,
                issuersCsv == null ? "" : issuersCsv),
                issuerUri);
    }

    /** Resolve from a registry built the way the runtime builds it. */
    public static Resolution resolveFrom(final DomainRegistry registry, final String issuerUri) {
        Set<String> brands = registry.knownDomains();
        if (brands.isEmpty()) {
            return fallback("no issuer is configured, so every principal resolves '"
                    + DomainRegistry.DEFAULT_DOMAIN + "', which every stored row already carries");
        }
        if (brands.size() > 1) {
            return fallback("app.tenancy.issuers names " + brands.size() + " brands " + brands
                    + ", so there is no single launch domain; supply user.restamp.target.domain"
                    + " explicitly if a cut-over is intended");
        }
        if (registry.isMultiIssuer()) {
            return fallback("app.tenancy.issuers configures " + registry.trustedIssuers().size()
                    + " issuer pairs naming one brand; this is already a multi-issuer cluster,"
                    + " where a '" + DomainRegistry.DEFAULT_DOMAIN + "' row can be a SUPERADMIN"
                    + " write. Supply user.restamp.target.domain explicitly if a cut-over is intended");
        }
        String only = brands.iterator().next();
        if (DomainRegistry.DEFAULT_DOMAIN.equals(only)) {
            return fallback("the registry is in single-issuer back-compat mode and every"
                    + " principal resolves '" + DomainRegistry.DEFAULT_DOMAIN
                    + "', the stamp the rows already carry");
        }
        if (!isSpellableAsDomainColumn(only)) {
            return fallback("the brand derived from app.tenancy.issuers ('" + only
                    + "') is not spellable as ^[a-z0-9-]{1,64}$");
        }
        String trustedBrand = registry.domainOf(issuerUri);
        if (!only.equals(trustedBrand)) {
            return fallback("app.tenancy.issuers names one brand ('" + only + "') but not on the"
                    + " issuer this resource server trusts (issuer-uri="
                    + (issuerUri == null || issuerUri.isBlank() ? "<unset>" : issuerUri)
                    + "), so re-stamping to it would hide every row from every principal");
        }
        return new Resolution(only, Source.ISSUER_MAPPING, true,
                "app.tenancy.issuers names exactly one brand ('" + only
                        + "') on the trusted issuer");
    }

    private static Resolution fallback(final String reason) {
        return new Resolution(FALLBACK_DOMAIN, Source.FALLBACK, false, reason);
    }
}
