package cc.linearjeph.lof;

/** Error returned by the LOF API or raised by the client transport. */
public class LofException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final int status;
    private final String code;

    public LofException(int status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }

    public LofException(String message, Throwable cause) {
        super(message, cause);
        this.status = 0;
        this.code = "transport_error";
    }

    /** HTTP status, or 0 for transport failures. */
    public int status() { return status; }

    /** House error code from {"error":{"code":...}} (for example plan_required). */
    public String code() { return code; }
}
