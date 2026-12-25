using BreachScreening.Password;
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.AspNetCore.Identity.Mvc.Data;
using BreachScreening.Password.AspNetCore.Identity.Mvc.Filters;
using BreachScreening.Password.AspNetCore.Identity.Mvc.Models;
using BreachScreening.Password.AspNetCore.Identity.Mvc.Services;
using BreachScreening.Password.Blacklist;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using OpenTelemetry.Exporter;
using OpenTelemetry.Logs;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using Polly;
using Polly.RateLimiting;
using Polly.Timeout;
using ZiggyCreatures.Caching.Fusion;

var builder = WebApplication.CreateBuilder(args);

string? otlpEndpoint = builder.Configuration["Otel:CollectorEndpoint"];
if (!string.IsNullOrWhiteSpace(otlpEndpoint))
{
    builder.Services.AddOpenTelemetry()
        .ConfigureResource(resource => resource.AddService("BreachScreening.Samples.Mvc"))
        .WithLogging(
            logging => logging.AddOtlpExporter(options =>
            {
                options.Endpoint = new Uri(otlpEndpoint, UriKind.Absolute);
                options.Protocol = OtlpExportProtocol.Grpc;
            }),
            loggingOptions =>
            {
                loggingOptions.IncludeFormattedMessage = true;
                loggingOptions.IncludeScopes = true;
            })
        .WithMetrics(metrics => metrics
            .AddMeter(
                HibpPasswordScreeningDiagnostics.MeterName,
                HibpRangeCacheDiagnostics.MeterName,
                // Built-in HttpClient metrics: HIBP http.client.request.duration
                // measurements carry http.client.name = BreachScreening.Password.Hibp.
                "System.Net.Http",
                // FusionCache meters: high-level operations/hit/miss, plus the
                // memory-level hit/miss/evict counters used by the HIBP range cache.
                FusionCacheDiagnostics.MeterName,
                FusionCacheDiagnostics.MeterNameMemoryLevel)
            .AddOtlpExporter(options =>
            {
                options.Endpoint = new Uri(otlpEndpoint, UriKind.Absolute);
                options.Protocol = OtlpExportProtocol.Grpc;
            }));
}

string dataDirectory = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
Directory.CreateDirectory(dataDirectory);

// Default to a local SQLite file. Tests override ConnectionStrings:DefaultConnection
// with an isolated temporary database file.
string connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
    ?? $"Data Source={Path.Combine(dataDirectory, "sample.db")}";
builder.Services.AddDbContext<AppDbContext>(options => options.UseSqlite(connectionString));

builder.Services.AddIdentity<ApplicationUser, IdentityRole>(options =>
    {
        // Relax complexity rules so the breached-password check is easy to try.
        options.Password.RequiredLength = 8;
        options.Password.RequireDigit = false;
        options.Password.RequireLowercase = false;
        options.Password.RequireUppercase = false;
        options.Password.RequireNonAlphanumeric = false;
    })
    .AddEntityFrameworkStores<AppDbContext>()
    .AddDefaultTokenProviders();

// Local common-password pre-check; register before HIBP so common passwords
// avoid outbound HIBP requests.
builder.Services.AddBlacklistPasswordScreening();

// HIBP password screening with host-configured HTTP resilience.
builder.Services
    .AddHibpPasswordScreening(options =>
    {
        options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
        options.UserAgent = "BreachScreening.Samples.Mvc/1.0";
        // Leave room for the resilience pipeline to enforce its shorter total timeout.
        options.Timeout = TimeSpan.FromSeconds(10);
        // Outbound token-bucket throttling for HIBP requests; defaults to enabled.
        builder.Configuration.GetSection("Hibp:RateLimiting").Bind(options.RateLimiting);
        options.ExceptionFailureReasonMapper = static exception => exception switch
        {
            TimeoutRejectedException => PasswordScreeningFailureReasons.Timeout,
            RateLimiterRejectedException => PasswordScreeningFailureReasons.RateLimited,
            ExecutionRejectedException => PasswordScreeningFailureReasons.Unavailable,
            _ => null
        };
    })
    .AddStandardResilienceHandler(options =>
    {
        options.TotalRequestTimeout.Timeout = TimeSpan.FromSeconds(6);
        options.AttemptTimeout.Timeout = TimeSpan.FromSeconds(2);
        options.Retry.MaxRetryAttempts = 2;
    });

// Optional FusionCache range caching from BreachScreening.Password.Hibp.Cache.
// Keep it next to the HIBP registration; fresh cache hits are ordered to skip
// rate limiting and the resilience pipeline.
builder.Services
    .AddHibpRangeCache(options =>
    {
        builder.Configuration
            .GetSection(HibpRangeCacheOptions.SectionName)
            .Bind(options);
    })
    .WithOptions((_, fusionOptions) =>
    {
        // FusionCache-level options; keep HIBP cache durations/sizing in Hibp:RangeCache.
        builder.Configuration
            .GetSection("FusionCache")
            .Bind(fusionOptions);
    });

builder.Services.AddScoped<IPasswordScreeningUserState<ApplicationUser>, ApplicationUserState>();
builder.Services.AddPasswordScreeningValidator<ApplicationUser>(options =>
{
    options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange;
});

builder.Services.AddScoped<RequirePasswordChangeFilter>();
builder.Services.AddControllersWithViews(options =>
{
    options.Filters.AddService<RequirePasswordChangeFilter>();
});

var app = builder.Build();

using (var scope = app.Services.CreateScope())
{
    scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.EnsureCreated();
}

app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapControllerRoute(
    name: "default",
    pattern: "{controller=Home}/{action=Index}/{id?}");

app.Run();

public partial class Program;
