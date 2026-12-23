package net.hugmesh.userbff.config;

import static org.assertj.core.api.Assertions.assertThat;

import net.hugmesh.commons.security.DomainRegistry;
import net.hugmesh.userbff.config.RestampLaunchDomain.Resolution;
import net.hugmesh.userbff.config.RestampLaunchDomain.Source;
import org.junit.jupiter.api.Test;

/** Which configurations arm the cut-over re-stamp (hugmesh-generator#344). */
class RestampLaunchDomainTest {

    private static final String ISSUER = "https://id.acme.test";

    @Test
    void oneBrandOnTheTrustedIssuerArms() {
        Resolution r = RestampLaunchDomain.resolve(ISSUER, ISSUER + "=acme");
        assertThat(r.domain()).isEqualTo("acme");
        assertThat(r.source()).isEqualTo(Source.ISSUER_MAPPING);
        assertThat(r.armsRestamp()).isTrue();
    }

    @Test
    void theTargetIsExactlyWhatTheRuntimeRegistryResolves() {
        String csv = ISSUER + "/=Brand A";
        Resolution r = RestampLaunchDomain.resolve(ISSUER, csv);
        assertThat(r.domain())
                .isEqualTo(new DomainRegistry(ISSUER, csv).domainOf(ISSUER))
                .isEqualTo("brand-a");
        assertThat(r.armsRestamp()).isTrue();
    }

    @Test
    void nothingConfiguredDoesNotArm() {
        Resolution r = RestampLaunchDomain.resolve(ISSUER, "");
        assertThat(r.armsRestamp()).isFalse();
        assertThat(r.domain()).isEqualTo(RestampLaunchDomain.FALLBACK_DOMAIN);
        assertThat(r.source()).isEqualTo(Source.FALLBACK);
    }

    @Test
    void nullsDoNotArm() {
        assertThat(RestampLaunchDomain.resolve(null, null).armsRestamp()).isFalse();
    }

    @Test
    void twoBrandsDoNotArm() {
        String csv = ISSUER + "=acme,https://id.globex.test=globex";
        assertThat(RestampLaunchDomain.resolve(ISSUER, csv).armsRestamp()).isFalse();
    }

    @Test
    void twoPairsNamingOneBrandDoNotArm() {
        String csv = ISSUER + "=acme,https://id2.acme.test=acme";
        assertThat(RestampLaunchDomain.resolve(ISSUER, csv).armsRestamp()).isFalse();
    }

    @Test
    void onePairOnAnIssuerThisServerDoesNotTrustDoesNotArm() {
        Resolution r = RestampLaunchDomain.resolve("http://casdoor:8000", ISSUER + "=acme");
        assertThat(r.armsRestamp()).isFalse();
    }

    @Test
    void naming_default_ItselfDoesNotArm() {
        assertThat(RestampLaunchDomain.resolve(ISSUER, ISSUER + "=default").armsRestamp())
                .isFalse();
    }

    @Test
    void spellableMatchesTheColumnAlphabet() {
        assertThat(RestampLaunchDomain.isSpellableAsDomainColumn("acme-1")).isTrue();
        assertThat(RestampLaunchDomain.isSpellableAsDomainColumn("Acme")).isFalse();
        assertThat(RestampLaunchDomain.isSpellableAsDomainColumn("a".repeat(65))).isFalse();
        assertThat(RestampLaunchDomain.isSpellableAsDomainColumn(null)).isFalse();
    }
}
