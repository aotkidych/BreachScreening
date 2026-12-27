using System.Runtime.CompilerServices;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Tests;

internal static class TestEnvironment
{
    [ModuleInitializer]
    internal static void Initialize()
    {
        // sample appsettings.json exports OTLP to localhost:4317; clear it so tests don't wait on a collector.
        Environment.SetEnvironmentVariable("Otel__CollectorEndpoint", " ");
    }
}
