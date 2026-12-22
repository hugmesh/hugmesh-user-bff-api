package net.hugmesh.userbff.config;

/** Test-only bridge to the package-private {@link RestampDataGuard}. */
public final class RestampDataGuardAccess {

    private RestampDataGuardAccess() {
    }

    /** True when the guard refuses to arm. */
    public static boolean check(final String url, final String user, final String password,
            final String target) {
        return RestampDataGuard.check(url, user, password, target).refuse();
    }
}
