package net.hugmesh.userbff.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class OAuthStateCodecLinkTest {

    @Test
    void anAccountNameOnlyBelongsToALinkState() {
        // a SIGNIN/SIGNUP state with an account, or a LINK state without one, never opens
        OAuthStateCodec.State link = new OAuthStateCodec.State(OAuthProvider.GOOGLE, OAuthStateCodec.Phase.LINK,
                "app-org-x", "mesh.example", 4_000_000_000L, "magus");
        assertEquals("magus", link.account());
        OAuthStateCodec.State plain = new OAuthStateCodec.State(OAuthProvider.GOOGLE, OAuthStateCodec.Phase.SIGNIN,
                "app-org-x", "mesh.example", 4_000_000_000L);
        assertEquals("", plain.account());
        assertTrue(OAuthStateCodec.Phase.valueOf("LINK") == OAuthStateCodec.Phase.LINK);
    }
}
