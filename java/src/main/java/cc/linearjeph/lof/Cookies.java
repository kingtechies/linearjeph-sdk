package cc.linearjeph.lof;

/**
 * Set-Cookie builder with safe defaults: Secure, HttpOnly, SameSite=Lax, Path=/. With {@code hostPrefix(true)}
 * the name gets the {@code __Host-} prefix, which forces Secure, Path=/ and no Domain (browsers enforce it too).
 * Names and values containing control characters, spaces, {@code ;} {@code ,} or {@code "} are refused (header injection).
 */
public final class Cookies {
    private Cookies() {}

    public static Builder builder(String name, String value) { return new Builder(name, value); }

    public static final class Builder {
        private final String name;
        private final String value;
        private boolean secure = true;
        private boolean httpOnly = true;
        private String sameSite = "Lax";
        private String path = "/";
        private String domain;
        private long maxAge = -1;
        private boolean hostPrefix;

        private Builder(String name, String value) {
            this.name = name;
            this.value = value;
        }

        public Builder secure(boolean b) { secure = b; return this; }

        public Builder httpOnly(boolean b) { httpOnly = b; return this; }

        /** Lax, Strict or None (None forces Secure). */
        public Builder sameSite(String s) {
            if (!s.equals("Lax") && !s.equals("Strict") && !s.equals("None")) throw new IllegalArgumentException("bad SameSite");
            sameSite = s;
            return this;
        }

        public Builder path(String p) { path = p; return this; }

        public Builder domain(String d) { domain = d; return this; }

        public Builder maxAge(long seconds) { maxAge = seconds; return this; }

        public Builder hostPrefix(boolean b) { hostPrefix = b; return this; }

        public String build() {
            String n = hostPrefix && !name.startsWith("__Host-") ? "__Host-" + name : name;
            token(n, "cookie name");
            if (n.isEmpty()) throw new IllegalArgumentException("cookie name required");
            token(value, "cookie value");
            token(path, "cookie path");
            if (domain != null) token(domain, "cookie domain");
            boolean sec = secure || sameSite.equals("None") || n.startsWith("__Host-") || n.startsWith("__Secure-");
            if (n.startsWith("__Host-")) {
                if (domain != null) throw new IllegalArgumentException("__Host- cookies cannot set Domain");
                if (!path.equals("/")) throw new IllegalArgumentException("__Host- cookies need Path=/");
            }
            StringBuilder sb = new StringBuilder(n).append('=').append(value);
            sb.append("; Path=").append(path);
            if (domain != null) sb.append("; Domain=").append(domain);
            if (maxAge >= 0) sb.append("; Max-Age=").append(maxAge);
            if (sec) sb.append("; Secure");
            if (httpOnly) sb.append("; HttpOnly");
            sb.append("; SameSite=").append(sameSite);
            return sb.toString();
        }

        private static void token(String s, String what) {
            if (s == null) throw new IllegalArgumentException(what + " required");
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                if (c <= 0x20 || c == 0x7f || c == ';' || c == ',' || c == '"' || c == '\\') {
                    throw new IllegalArgumentException(what + " contains a forbidden character");
                }
            }
        }
    }
}
