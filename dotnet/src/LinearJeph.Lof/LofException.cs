namespace LinearJeph.Lof;

/// <summary>Raised by <see cref="LofClient"/> and the crypto helpers. Status is 0 for local failures.</summary>
public sealed class LofException : Exception
{
    public int Status { get; }
    public string Code { get; }

    public LofException(int status, string code, string message) : base(message)
    {
        Status = status;
        Code = code;
    }

    public LofException(string message, Exception? inner) : base(message, inner)
    {
        Status = 0;
        Code = "transport_error";
    }
}
