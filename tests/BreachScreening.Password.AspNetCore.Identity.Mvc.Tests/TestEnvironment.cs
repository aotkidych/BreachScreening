using System.Runtime.CompilerServices;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Tests;

internal static class TestEnvironment
{
    [ModuleInitializer]
    internal static void Initialize()
    {
        // The sample enables OTLP export to localhost:4317 from appsettings.json.
        // Override it to whitespace so Program.cs skips OpenTelemetry and host
        // shutdown does not wait on an unavailable collector.
        Environment.SetEnvironmentVariable("Otel__CollectorEndpoint", " ");
    }
}
