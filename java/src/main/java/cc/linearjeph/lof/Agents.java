package cc.linearjeph.lof;

import java.util.List;
import java.util.Locale;

/**
 * User-agent classification for the per-route {@code ai_agents} and {@code bots} rules. Signature-based only:
 * a client can lie, so treat a "no" as "not identified", and use challenges for anything that moves money.
 */
public final class Agents {
    private static final List<String> AI = List.of(
            "gptbot", "chatgpt-user", "oai-searchbot", "openai", "claudebot", "claude-user", "claude-searchbot",
            "anthropic-ai", "perplexitybot", "perplexity-user", "google-extended", "gemini-deep-research",
            "ccbot", "bytespider", "amazonbot", "meta-externalagent", "meta-externalfetcher", "cohere-ai",
            "diffbot", "imagesiftbot", "applebot-extended", "duckassistbot", "mistralai-user", "youbot",
            "timpibot", "omgili", "ai2bot", "petalbot", "operator", "browser-use", "browsergpt");
    private static final List<String> BOT = List.of(
            "bot", "crawler", "spider", "scrapy", "curl/", "wget/", "python-requests", "python-urllib", "aiohttp",
            "go-http-client", "httpclient", "libwww", "headlesschrome", "phantomjs", "selenium", "puppeteer",
            "playwright", "node-fetch", "axios/", "undici", "mechanize", "httpie", "postmanruntime", "slurp");

    private Agents() {}

    public static boolean isAiAgent(GuardRequest r) {
        String ua = r.userAgent().toLowerCase(Locale.ROOT);
        for (String t : AI) if (ua.contains(t)) return true;
        // Web Bot Auth: agents that sign requests announce themselves in Signature-Agent.
        return r.header("signature-agent") != null;
    }

    /** True for crawlers, scripted clients and headless browsers, and for an empty User-Agent. */
    public static boolean isBot(GuardRequest r) {
        String ua = r.userAgent().toLowerCase(Locale.ROOT);
        if (ua.isEmpty()) return true;
        for (String t : BOT) if (ua.contains(t)) return true;
        return false;
    }

    /** Paths that only scanners request. */
    public static boolean isScannerPath(String normalizedPath) {
        String p = normalizedPath.toLowerCase(Locale.ROOT);
        for (String s : SCANNER) {
            if (p.equals(s) || p.startsWith(s.endsWith("/") ? s : s + "/") || p.startsWith(s + ".")) return true;
        }
        return false;
    }

    private static final List<String> SCANNER = List.of(
            "/.env", "/.git", "/.svn", "/.hg", "/.aws", "/.ssh", "/.ds_store", "/wp-admin", "/wp-login.php",
            "/wp-content", "/wp-includes", "/xmlrpc.php", "/phpmyadmin", "/adminer", "/actuator",
            "/server-status", "/server-info", "/cgi-bin", "/vendor/phpunit", "/boaform", "/jenkins/script",
            "/manager/html", "/backup.sql", "/dump.sql", "/id_rsa");
}
