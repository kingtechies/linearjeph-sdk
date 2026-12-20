package cc.linearjeph.lof.adapters;

import cc.linearjeph.lof.LofClient;
import cc.linearjeph.lof.LofGuard;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

/**
 * Servlet {@code Filter} for Tomcat, Jetty, Undertow and Jakarta EE containers (Servlet 5+/6, package jakarta.servlet).
 *
 * <pre>
 * LofGuard guard = new LofGuard(new LofGuard.Config().client(LofClient.fromEnv(), System.getenv("LJ_BUNDLE_KEY")));
 * servletContext.addFilter("lof", new LofServletFilter(guard)).addMappingForUrlPatterns(null, false, "/*");
 * </pre>
 *
 * With the no-argument constructor (for web.xml) the filter builds its guard from {@code LJ_API_KEY},
 * {@code LJ_BASE_URL} and {@code LJ_BUNDLE_KEY} in {@link #init}. This file is not part of the default build; see the README.
 */
public final class LofServletFilter implements Filter {
    private volatile LofGuard guard;
    private final ServletBridge.Options options;

    public LofServletFilter() { this(null, new ServletBridge.Options()); }

    public LofServletFilter(LofGuard guard) { this(guard, new ServletBridge.Options()); }

    public LofServletFilter(LofGuard guard, ServletBridge.Options options) {
        this.guard = guard;
        this.options = options;
    }

    @Override
    public void init(FilterConfig filterConfig) throws ServletException {
        if (guard != null) return;
        String key = System.getenv("LJ_BUNDLE_KEY");
        try {
            guard = new LofGuard(new LofGuard.Config().client(LofClient.fromEnv(), key));
        } catch (RuntimeException e) {
            throw new ServletException("LOF filter: set LJ_API_KEY and LJ_BUNDLE_KEY, or pass a LofGuard", e);
        }
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (!(request instanceof HttpServletRequest) || !(response instanceof HttpServletResponse)) {
            chain.doFilter(request, response);
            return;
        }
        HttpServletResponse res = (HttpServletResponse) response;
        ServletBridge.Entry e = ServletBridge.enter(guard, options, (HttpServletRequest) request, res);
        if (!e.decision.allowed()) return;
        try {
            chain.doFilter(e.request, response);
        } finally {
            ServletBridge.leave(guard, e.guardRequest, res);
        }
    }
}
