using System.Net;
using System.Net.Http.Headers;
using System.Text;
using BreachScreening.Password.AspNetCore.Identity;
using BreachScreening.Password.Hibp;
using BreachScreening.Password.Hibp.Cache;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace BreachScreening.Password.AspNetCore.Identity.Tests.Integration;

public sealed class PasswordScreeningIdentityPipelineTests
{
    private const string Password = "password";
    private const string BreachedSuffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8";

    [Fact]
    public async Task CreateAsync_ReturnsPasswordBreached_WhenScreeningFindsBreachedPassword()
    {
        var handler = new StubHttpMessageHandler((_, _) => Ok($"{BreachedSuffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };

        IdentityResult result = await userManager.CreateAsync(user, Password);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, error => error.Code == "PasswordBreached");
        Assert.Equal(1, handler.CallCount);
        Assert.Null(await userManager.FindByNameAsync(user.UserName!));
    }

    [Fact]
    public async Task CreateAsync_Succeeds_WhenScreeningDoesNotFindPassword()
    {
        var handler = new StubHttpMessageHandler((_, _) => Ok($"{OtherSuffix}:1"));
        await using ServiceProvider provider = CreateProvider(handler);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };

        IdentityResult result = await userManager.CreateAsync(user, Password);

        Assert.True(result.Succeeded);
        Assert.Equal(1, handler.CallCount);
        Assert.NotNull(await userManager.FindByNameAsync(user.UserName!));
    }

    [Fact]
    public async Task CreateAsync_ReturnsPasswordTooLong_WithoutCallingHibp()
    {
        string password = new('a', PasswordScreeningContext.MaxPasswordLength + 1);
        var handler = new StubHttpMessageHandler((_, _) => Ok($"{BreachedSuffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };

        IdentityResult result = await userManager.CreateAsync(user, password);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, error => error.Code == "PasswordTooLong");
        Assert.Equal(0, handler.CallCount);
        Assert.Null(await userManager.FindByNameAsync(user.UserName!));
    }

    [Fact]
    public async Task CreateAsync_AllowsPassword_WhenHibpIsUnavailableAndUsingDefaultPolicy()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
            throw new HttpRequestException("HIBP unavailable"));
        await using ServiceProvider provider = CreateProvider(handler);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };

        IdentityResult result = await userManager.CreateAsync(user, Password);

        Assert.True(result.Succeeded);
        Assert.Equal(1, handler.CallCount);
        Assert.NotNull(await userManager.FindByNameAsync(user.UserName!));
    }

    [Fact]
    public async Task CreateAsync_ReturnsPasswordScreeningUnavailable_WhenHibpIsUnavailableAndFailClosed()
    {
        var handler = new StubHttpMessageHandler((_, _) =>
            throw new HttpRequestException("HIBP unavailable"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            configureValidator: options =>
                options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.Reject);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };

        IdentityResult result = await userManager.CreateAsync(user, Password);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, error => error.Code == "PasswordScreeningUnavailable");
        Assert.Equal(1, handler.CallCount);
        Assert.Null(await userManager.FindByNameAsync(user.UserName!));
    }

    [Fact]
    public async Task CreateAsync_RequiresPasswordChange_WhenHibpIsUnavailableAndConfigured()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? throw new HttpRequestException("HIBP unavailable")
            : Ok($"{OtherSuffix}:1"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            configureValidator: options =>
                options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange,
            registerUserState: true);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };

        IdentityResult createResult = await userManager.CreateAsync(user, Password);

        Assert.True(createResult.Succeeded);
        Assert.True(user.MustChangePassword);
        Assert.Equal(1, handler.CallCount);

        IdentityResult changeResult = await userManager.ChangePasswordAsync(user, Password, "new-password");

        Assert.True(changeResult.Succeeded);
        Assert.False(user.MustChangePassword);
        Assert.Equal(2, handler.CallCount);
    }

    [Fact]
    public async Task ChangePasswordAsync_ReturnsPasswordBreached_WhenNewPasswordIsBreached()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok($"{OtherSuffix}:1")
            : Ok($"{BreachedSuffix}:3"));
        await using ServiceProvider provider = CreateProvider(handler);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };
        IdentityResult createResult = await userManager.CreateAsync(user, "old-password");
        Assert.True(createResult.Succeeded);

        IdentityResult result = await userManager.ChangePasswordAsync(
            user,
            "old-password",
            Password);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, error => error.Code == "PasswordBreached");
        Assert.Equal(2, handler.CallCount);
        Assert.True(await userManager.CheckPasswordAsync(user, "old-password"));
        Assert.False(await userManager.CheckPasswordAsync(user, Password));
    }

    [Fact]
    public async Task ResetPasswordAsync_ReturnsPasswordBreached_WhenNewPasswordIsBreached()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok($"{OtherSuffix}:1")
            : Ok($"{BreachedSuffix}:3"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            registerTokenProviders: true);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice" };
        IdentityResult createResult = await userManager.CreateAsync(user, "old-password");
        Assert.True(createResult.Succeeded);
        string token = await userManager.GeneratePasswordResetTokenAsync(user);

        IdentityResult result = await userManager.ResetPasswordAsync(user, token, Password);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, error => error.Code == "PasswordBreached");
        Assert.Equal(2, handler.CallCount);
        Assert.True(await userManager.CheckPasswordAsync(user, "old-password"));
        Assert.False(await userManager.CheckPasswordAsync(user, Password));
    }

    [Fact]
    public async Task ResetPasswordAsync_SucceedsScreensAndClearsChangeRequired_WhenNewPasswordIsNotBreached()
    {
        var handler = new StubHttpMessageHandler((_, _) => Ok($"{OtherSuffix}:1"));
        await using ServiceProvider provider = CreateProvider(
            handler,
            configureValidator: options =>
                options.NotVerifiedBehavior = PasswordScreeningNotVerifiedBehavior.AllowAndRequireChange,
            registerUserState: true,
            registerTokenProviders: true);
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();
        var user = new TestUser { UserName = "alice", MustChangePassword = true };
        IdentityResult createResult = await userManager.CreateAsync(user, "old-password");
        Assert.True(createResult.Succeeded);
        user.MustChangePassword = true;
        string token = await userManager.GeneratePasswordResetTokenAsync(user);

        IdentityResult result = await userManager.ResetPasswordAsync(user, token, "new-password");

        Assert.True(result.Succeeded);
        Assert.False(user.MustChangePassword);
        Assert.Equal(2, handler.CallCount);
        Assert.False(await userManager.CheckPasswordAsync(user, "old-password"));
        Assert.True(await userManager.CheckPasswordAsync(user, "new-password"));
    }

    [Fact]
    public async Task CreateAsync_ReusesRevalidatedCachedRange_WhenServerReturnsNotModified()
    {
        var handler = new StubHttpMessageHandler((index, _) => index == 0
            ? Ok($"{BreachedSuffix}:3", "\"etag-v1\"")
            : new HttpResponseMessage(HttpStatusCode.NotModified));
        await using ServiceProvider provider = CreateProvider(handler, configureCache: options =>
        {
            options.Duration = TimeSpan.FromMilliseconds(50);
            options.FailSafeMaxDuration = TimeSpan.FromMinutes(1);
        });
        using var scope = provider.CreateScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<TestUser>>();

        IdentityResult firstResult = await userManager.CreateAsync(
            new TestUser { UserName = "alice" },
            Password);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        IdentityResult secondResult = await userManager.CreateAsync(
            new TestUser { UserName = "bob" },
            Password);

        Assert.False(firstResult.Succeeded);
        Assert.Contains(firstResult.Errors, error => error.Code == "PasswordBreached");
        Assert.False(secondResult.Succeeded);
        Assert.Contains(secondResult.Errors, error => error.Code == "PasswordBreached");
        Assert.Equal(2, handler.CallCount);
        Assert.Null(handler.IfNoneMatches[0]);
        Assert.Equal("\"etag-v1\"", handler.IfNoneMatches[1]);
    }

    private static string OtherSuffix => new('0', BreachedSuffix.Length);

    private static ServiceProvider CreateProvider(
        HttpMessageHandler handler,
        Action<PasswordScreeningValidatorOptions>? configureValidator = null,
        bool registerUserState = false,
        bool registerTokenProviders = false,
        Action<HibpRangeCacheOptions>? configureCache = null)
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<IUserStore<TestUser>, InMemoryUserStore>();
        IdentityBuilder identityBuilder = services.AddIdentityCore<TestUser>();
        if (registerTokenProviders)
        {
            services.AddDataProtection();
            identityBuilder.AddDefaultTokenProviders();
        }

        services.Configure<IdentityOptions>(options =>
        {
            options.Password.RequiredLength = 1;
            options.Password.RequireDigit = false;
            options.Password.RequireLowercase = false;
            options.Password.RequireNonAlphanumeric = false;
            options.Password.RequireUppercase = false;
        });
        services
            .AddHibpPasswordScreening(options =>
            {
                options.BaseAddress = new Uri("https://api.pwnedpasswords.com/");
                options.UserAgent = "BreachScreening.Tests/1.0";
            })
            .ConfigurePrimaryHttpMessageHandler(() => handler);
        services.AddHibpRangeCache(configureCache);
        if (configureValidator is null)
        {
            services.AddPasswordScreeningValidator<TestUser>();
        }
        else
        {
            services.AddPasswordScreeningValidator<TestUser>(configureValidator);
        }

        if (registerUserState)
        {
            services.AddScoped<IPasswordScreeningUserState<TestUser>, TestUserState>();
        }

        return services.BuildServiceProvider();
    }

    private static HttpResponseMessage Ok(string body, string? etag = null)
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(body, Encoding.UTF8)
        };

        if (etag is not null)
        {
            response.Headers.ETag = new EntityTagHeaderValue(etag);
        }

        return response;
    }

    private sealed class TestUser
    {
        public string? Id { get; set; } = Guid.NewGuid().ToString();

        public string? UserName { get; set; }

        public string? NormalizedUserName { get; set; }

        public string? PasswordHash { get; set; }

        public bool MustChangePassword { get; set; }
    }

    private sealed class TestUserState : IPasswordScreeningUserState<TestUser>
    {
        public void SetChangeRequired(TestUser user, bool required) =>
            user.MustChangePassword = required;
    }

    private sealed class InMemoryUserStore : IUserPasswordStore<TestUser>
    {
        private readonly Dictionary<string, TestUser> _users = new();

        public Task<IdentityResult> CreateAsync(TestUser user, CancellationToken cancellationToken)
        {
            _users[user.Id!] = user;
            return Task.FromResult(IdentityResult.Success);
        }

        public Task<IdentityResult> DeleteAsync(TestUser user, CancellationToken cancellationToken)
        {
            _users.Remove(user.Id!);
            return Task.FromResult(IdentityResult.Success);
        }

        public void Dispose()
        {
        }

        public Task<TestUser?> FindByIdAsync(string userId, CancellationToken cancellationToken) =>
            Task.FromResult(_users.GetValueOrDefault(userId));

        public Task<TestUser?> FindByNameAsync(
            string normalizedUserName,
            CancellationToken cancellationToken) =>
            Task.FromResult(_users.Values.FirstOrDefault(
                user => user.NormalizedUserName == normalizedUserName));

        public Task<string?> GetNormalizedUserNameAsync(
            TestUser user,
            CancellationToken cancellationToken) =>
            Task.FromResult(user.NormalizedUserName);

        public Task<string?> GetPasswordHashAsync(TestUser user, CancellationToken cancellationToken) =>
            Task.FromResult(user.PasswordHash);

        public Task<string> GetUserIdAsync(TestUser user, CancellationToken cancellationToken) =>
            Task.FromResult(user.Id!);

        public Task<string?> GetUserNameAsync(TestUser user, CancellationToken cancellationToken) =>
            Task.FromResult(user.UserName);

        public Task<bool> HasPasswordAsync(TestUser user, CancellationToken cancellationToken) =>
            Task.FromResult(user.PasswordHash is not null);

        public Task SetNormalizedUserNameAsync(
            TestUser user,
            string? normalizedName,
            CancellationToken cancellationToken)
        {
            user.NormalizedUserName = normalizedName;
            return Task.CompletedTask;
        }

        public Task SetPasswordHashAsync(
            TestUser user,
            string? passwordHash,
            CancellationToken cancellationToken)
        {
            user.PasswordHash = passwordHash;
            return Task.CompletedTask;
        }

        public Task SetUserNameAsync(
            TestUser user,
            string? userName,
            CancellationToken cancellationToken)
        {
            user.UserName = userName;
            return Task.CompletedTask;
        }

        public Task<IdentityResult> UpdateAsync(TestUser user, CancellationToken cancellationToken)
        {
            _users[user.Id!] = user;
            return Task.FromResult(IdentityResult.Success);
        }
    }

    private sealed class StubHttpMessageHandler(
        Func<int, HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        public List<string?> IfNoneMatches { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken)
        {
            int index = CallCount;
            CallCount++;
            IfNoneMatches.Add(
                request.Headers.TryGetValues("If-None-Match", out IEnumerable<string>? values)
                    ? string.Join(",", values)
                    : null);

            return Task.FromResult(respond(index, request));
        }
    }
}
