using BreachScreening.Password;
using Microsoft.Extensions.DependencyInjection;

namespace BreachScreening.Password.Hibp.Internal;

internal sealed class LazyHibpPasswordScreeningProvider(IServiceProvider services)
    : IPasswordScreeningProvider
{
    private readonly object _sync = new();
    private HibpPasswordScreeningService? _service;

    public int Order => PasswordScreeningProviderOrders.Default;

    public Task<PasswordScreeningResult> ScreenAsync(
        PasswordScreeningContext context,
        CancellationToken cancellationToken = default) =>
        GetService().ScreenAsync(context, cancellationToken);

    private HibpPasswordScreeningService GetService()
    {
        HibpPasswordScreeningService? service = _service;
        if (service is not null)
        {
            return service;
        }

        lock (_sync)
        {
            return _service ??= services.GetRequiredService<HibpPasswordScreeningService>();
        }
    }
}
