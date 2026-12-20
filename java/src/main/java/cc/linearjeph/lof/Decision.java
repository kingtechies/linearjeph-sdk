package cc.linearjeph.lof;

import java.util.List;
import java.util.Map;

/**
 * What the guard decided. {@code status} is the HTTP status to answer with when the action is not ALLOW:
 * challenge 401 (with {@code LOF-Challenge: required}), block 403, rate_limited 429 (with Retry-After),
 * tarpit 403 after {@code tarpitMillis}. {@code headers} always carries {@code LOF-Request-Id} and the security
 * headers, and should be written on every response.
 */
public record Decision(Action action, int status, String reason, String requestId, long retryAfterSeconds,
                       long tarpitMillis, Map<String, String> headers, List<String> signals) {

    public enum Action {
        ALLOW("allow"), CHALLENGE("challenge"), BLOCK("block"), RATE_LIMITED("rate_limited"), TARPIT("tarpit");

        private final String wire;

        Action(String wire) { this.wire = wire; }

        public String wire() { return wire; }
    }

    public boolean allowed() { return action == Action.ALLOW; }

    /** Small JSON body for the refusal. Never echoes request data. */
    public String body() {
        return "{\"error\":{\"code\":\"" + action.wire() + "\",\"message\":\"Request refused\",\"request_id\":\"" + requestId + "\"}}";
    }
}
