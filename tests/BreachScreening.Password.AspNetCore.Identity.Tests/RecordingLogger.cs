using Microsoft.Extensions.Logging;

namespace BreachScreening.Password.AspNetCore.Identity.Tests;

internal sealed class RecordingLogger<T> : ILogger<T>
{
    private readonly LogLevel _minimumLevel;

    public RecordingLogger(LogLevel minimumLevel = LogLevel.Trace)
    {
        _minimumLevel = minimumLevel;
    }

    public List<LogEntry> Entries { get; } = [];

    public bool IsEnabled(LogLevel logLevel) =>
        logLevel != LogLevel.None && logLevel >= _minimumLevel;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        if (!IsEnabled(logLevel))
        {
            return;
        }

        Entries.Add(new LogEntry(logLevel, eventId, formatter(state, exception), exception));
    }
}

internal sealed record LogEntry(
    LogLevel Level,
    EventId EventId,
    string Message,
    Exception? Exception);
