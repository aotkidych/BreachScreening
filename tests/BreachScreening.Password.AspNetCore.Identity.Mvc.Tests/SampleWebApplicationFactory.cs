using BreachScreening.Password.AspNetCore.Identity.Mvc.Data;
using BreachScreening.Password.Hibp;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Tests;

/// <summary>
/// Boots the MVC sample in-memory with a temporary SQLite file per instance
/// and a stub HIBP handler (no live HIBP calls).
/// </summary>
public sealed class SampleWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly string _tempDirectory;
    private bool _disposed;

    public SampleWebApplicationFactory()
    {
        _tempDirectory = Path.Combine(
            Path.GetTempPath(),
            "BreachScreening.Mvc.Tests",
            Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDirectory);
        DatabasePath = Path.Combine(_tempDirectory, "sample.db");
    }

    public string DatabasePath { get; }

    public StubHibpHandler Hibp { get; } = new();

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.ConfigureServices(services =>
        {
            // Swap in a fresh temporary SQLite database for this factory instance.
            for (int i = services.Count - 1; i >= 0; i--)
            {
                Type serviceType = services[i].ServiceType;
                bool isAppDbContextOptions = serviceType == typeof(DbContextOptions<AppDbContext>);
                bool isOptionsConfiguration = serviceType.IsGenericType
                    && serviceType.GenericTypeArguments is [Type contextType]
                    && contextType == typeof(AppDbContext)
                    && serviceType.Name.StartsWith("IDbContextOptionsConfiguration", StringComparison.Ordinal);
                if (isAppDbContextOptions || isOptionsConfiguration)
                {
                    services.RemoveAt(i);
                }
            }

            // Pooling=False releases the SQLite handle on dispose so temp files can be deleted.
            services.AddDbContext<AppDbContext>(options =>
                options.UseSqlite($"Data Source={DatabasePath};Pooling=False"));

            services
                .AddHttpClient(HibpPasswordScreeningServiceCollectionExtensions.HttpClientName)
                .ConfigurePrimaryHttpMessageHandler(() => Hibp);
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);

        if (!disposing || _disposed)
        {
            return;
        }

        _disposed = true;
        DeleteTempDirectory();
    }

    private void DeleteTempDirectory()
    {
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                if (Directory.Exists(_tempDirectory))
                {
                    Directory.Delete(_tempDirectory, recursive: true);
                }

                return;
            }
            catch (IOException) when (attempt < 9)
            {
                Thread.Sleep(50);
            }
            catch (UnauthorizedAccessException) when (attempt < 9)
            {
                Thread.Sleep(50);
            }
            catch (IOException)
            {
                return;
            }
            catch (UnauthorizedAccessException)
            {
                return;
            }
        }
    }
}
