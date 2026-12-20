package cc.linearjeph.lof.adapters;

import cc.linearjeph.lof.LofGuard;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Spring Framework 6 / Spring Boot 3 adapter ({@link OncePerRequestFilter}). Register it as a bean and Boot adds it
 * to the filter chain:
 *
 * <pre>
 * &#64;Bean LofSpringFilter lofFilter(LofGuard guard) { return new LofSpringFilter(guard); }
 * </pre>
 *
 * Not part of the default build; compiled only when both the servlet API and spring-web are on the classpath.
 */
public final class LofSpringFilter extends OncePerRequestFilter {
    private final LofGuard guard;
    private final ServletBridge.Options options;

    public LofSpringFilter(LofGuard guard) { this(guard, new ServletBridge.Options()); }

    public LofSpringFilter(LofGuard guard, ServletBridge.Options options) {
        this.guard = guard;
        this.options = options;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        ServletBridge.Entry e = ServletBridge.enter(guard, options, request, response);
        if (!e.decision.allowed()) return;
        try {
            chain.doFilter(e.request, response);
        } finally {
            ServletBridge.leave(guard, e.guardRequest, response);
        }
    }
}
