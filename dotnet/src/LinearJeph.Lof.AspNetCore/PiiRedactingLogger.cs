using LinearJeph.Lof;
using Microsoft.Extensions.Logging;

namespace LinearJeph.Lof.AspNetCore;

/// <summary>
/// Wraps a logger provider so that every message passes through <see cref="PiiRedactor"/> first: BVN/NIN-shaped numbers,
/// phone numbers, emails, card-length digits, ljk_/whsec_/lofbk_ keys and JWTs never reach the sink.
/// Wrap the sink you register, for example <c>builder.Logging.AddProvider(new PiiRedactingLoggerProvider(new MyProvider()))</c>.
/// Exception objects are passed through unchanged (their messages can still hold data, so keep raw values out of exceptions).
/// </summary>
public sealed class PiiRedactingLoggerProvider : ILoggerProvider
{
    private readonly ILoggerProvider _inner;
    public PiiRedactingLoggerProvider(ILoggerProvider inner) { _inner = inner; }
    public ILogger CreateLogger(string categoryName) => new PiiRedactingLogger(_inner.CreateLogger(categoryName));
    public void Dispose() => _inner.Dispose();
}

public sealed class PiiRedactingLogger : ILogger
{
    private readonly ILogger _inner;
    public PiiRedactingLogger(ILogger inner) { _inner = inner; }
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => _inner.BeginScope(state);
    public bool IsEnabled(LogLevel logLevel) => _inner.IsEnabled(logLevel);

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
    {
        if (!IsEnabled(logLevel)) return;
        var message = PiiRedactor.Redact(formatter(state, exception));
        _inner.Log(logLevel, eventId, message, exception, static (s, _) => s);
    }
}
