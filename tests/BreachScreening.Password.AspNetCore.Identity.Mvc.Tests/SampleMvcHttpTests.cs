using System.Net;
using System.Net.Http;
using AngleSharp.Dom;
using Microsoft.AspNetCore.Mvc.Testing;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Tests;

/// <summary>
/// HTTP-level end-to-end tests for the MVC sample using WebApplicationFactory&lt;Program&gt;
/// and AngleSharp form parsing. Each test gets its own temporary SQLite database.
/// </summary>
public sealed class SampleMvcHttpTests
{
    private const string BreachedPassword = "password";
    private const string NonBlacklistedBreachedPassword = "Hibp-Breached-Not-Common-2026!";
    private const string SafePassword = "correct-horse-battery-staple";
    private const string NewSafePassword = "another-safe-password";
    private const string BreachedMessage = "This password has appeared in a known data breach.";

    [Fact]
    public async Task AnonymousRequest_ToProtectedPage_RedirectsToLogin()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);

        using HttpResponseMessage response = await client.GetAsync("/Account/ChangePassword");

        AssertRedirect(response, "/Account/Login");
    }

    [Fact]
    public async Task Register_WithBreachedPassword_IsRejectedAndStaysAnonymous()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);
        string email = NewEmail();

        using HttpResponseMessage response = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/Register",
            ("Email", email),
            ("Password", BreachedPassword));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(BreachedMessage, await response.Content.ReadAsStringAsync());
        Assert.Equal(0, factory.Hibp.CallCount);
        Assert.True(File.Exists(factory.DatabasePath), "The isolated SQLite database should have been created.");

        using HttpResponseMessage home = await client.GetAsync("/");
        AssertRedirect(home, "/Account/Login");
    }

    [Fact]
    public async Task Register_WithNonBlacklistedBreachedPassword_FlowsThroughHibpCacheAndIdentity()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);
        string firstEmail = NewEmail();
        string secondEmail = NewEmail();

        using HttpResponseMessage first = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/Register",
            ("Email", firstEmail),
            ("Password", NonBlacklistedBreachedPassword));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Contains(BreachedMessage, await first.Content.ReadAsStringAsync());
        Assert.Equal(1, factory.Hibp.CallCount);

        using HttpResponseMessage second = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/Register",
            ("Email", secondEmail),
            ("Password", NonBlacklistedBreachedPassword));
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        Assert.Contains(BreachedMessage, await second.Content.ReadAsStringAsync());
        Assert.Equal(1, factory.Hibp.CallCount);
    }

    [Fact]
    public async Task Register_WithSafePassword_SignsIn_AndChangePasswordScreensNewPassword()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);
        string email = NewEmail();

        using HttpResponseMessage register = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/Register",
            ("Email", email),
            ("Password", SafePassword));
        AssertRedirect(register, "/");
        await AssertSignedInAsync(client, email);

        using HttpResponseMessage rejected = await SubmitFormFromPathAsync(
            client,
            "/Account/ChangePassword",
            "/Account/ChangePassword",
            ("CurrentPassword", SafePassword),
            ("NewPassword", BreachedPassword));
        Assert.Equal(HttpStatusCode.OK, rejected.StatusCode);
        Assert.Contains(BreachedMessage, await rejected.Content.ReadAsStringAsync());

        using HttpResponseMessage changed = await SubmitFormFromPathAsync(
            client,
            "/Account/ChangePassword",
            "/Account/ChangePassword",
            ("CurrentPassword", SafePassword),
            ("NewPassword", NewSafePassword));
        AssertRedirect(changed, "/");
        await AssertSignedInAsync(client, email);
    }

    [Fact]
    public async Task RegisterWithoutPassword_AddPassword_ScreensNewPassword()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);
        string email = NewEmail();

        using HttpResponseMessage register = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/RegisterWithoutPassword",
            ("Email", email));
        AssertRedirect(register, "/");

        using HttpResponseMessage home = await GetPageAsync(client, "/");
        Assert.Contains("No password set.", await home.Content.ReadAsStringAsync());

        using HttpResponseMessage rejected = await SubmitFormFromPathAsync(
            client,
            "/Account/AddPassword",
            "/Account/AddPassword",
            ("NewPassword", BreachedPassword));
        Assert.Equal(HttpStatusCode.OK, rejected.StatusCode);
        Assert.Contains(BreachedMessage, await rejected.Content.ReadAsStringAsync());

        using HttpResponseMessage added = await SubmitFormFromPathAsync(
            client,
            "/Account/AddPassword",
            "/Account/AddPassword",
            ("NewPassword", SafePassword));
        AssertRedirect(added, "/");
        await AssertSignedInAsync(client, email);
    }

    [Fact]
    public async Task ForgotPassword_ResetPassword_ScreensNewPassword_ThenLoginWorks()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);
        string email = NewEmail();

        using HttpResponseMessage register = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/Register",
            ("Email", email),
            ("Password", SafePassword));
        AssertRedirect(register, "/");

        using HttpResponseMessage logout = await SubmitFormFromPathAsync(
            client,
            "/",
            "/Account/Logout");
        AssertRedirect(logout, "/");

        using HttpResponseMessage forgotForBreached = await SubmitFormFromPathAsync(
            client,
            "/Account/ForgotPassword",
            "/Account/ForgotPassword",
            ("Email", email));
        Assert.Equal(HttpStatusCode.OK, forgotForBreached.StatusCode);

        using HttpResponseMessage rejectedReset = await SubmitFormAsync(
            client,
            forgotForBreached,
            "/Account/ResetPassword",
            ("Password", BreachedPassword));
        Assert.Equal(HttpStatusCode.OK, rejectedReset.StatusCode);
        Assert.Contains(BreachedMessage, await rejectedReset.Content.ReadAsStringAsync());

        using HttpResponseMessage forgotForSafe = await SubmitFormFromPathAsync(
            client,
            "/Account/ForgotPassword",
            "/Account/ForgotPassword",
            ("Email", email));
        using HttpResponseMessage reset = await SubmitFormAsync(
            client,
            forgotForSafe,
            "/Account/ResetPassword",
            ("Password", NewSafePassword));
        AssertRedirect(reset, "/Account/Login");

        using HttpResponseMessage login = await SubmitFormFromPathAsync(
            client,
            "/Account/Login",
            "/Account/Login",
            ("Email", email),
            ("Password", NewSafePassword));
        AssertRedirect(login, "/");
        await AssertSignedInAsync(client, email);
    }

    [Fact]
    public async Task Register_WhenScreeningIsUnavailable_RequiresPasswordChangeBeforeHome()
    {
        using var factory = new SampleWebApplicationFactory();
        using HttpClient client = CreateClient(factory);
        string email = NewEmail();
        factory.Hibp.StatusCode = HttpStatusCode.BadRequest;

        using HttpResponseMessage register = await SubmitFormFromPathAsync(
            client,
            "/Account/Register",
            "/Account/Register",
            ("Email", email),
            ("Password", SafePassword));
        AssertRedirect(register, "/");

        using HttpResponseMessage home = await client.GetAsync("/");
        AssertRedirect(home, "/Account/ChangePassword");

        factory.Hibp.StatusCode = HttpStatusCode.OK;

        using HttpResponseMessage changed = await SubmitFormFromPathAsync(
            client,
            "/Account/ChangePassword",
            "/Account/ChangePassword",
            ("CurrentPassword", SafePassword),
            ("NewPassword", NewSafePassword));
        AssertRedirect(changed, "/");
        await AssertSignedInAsync(client, email);
    }

    private static HttpClient CreateClient(SampleWebApplicationFactory factory) =>
        factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            AllowAutoRedirect = false,
        });

    private static string NewEmail() => $"{Guid.NewGuid():N}@example.test";

    private static async Task<HttpResponseMessage> GetPageAsync(HttpClient client, string path)
    {
        HttpResponseMessage response = await client.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return response;
    }

    private static async Task<HttpResponseMessage> SubmitFormFromPathAsync(
        HttpClient client,
        string pagePath,
        string formAction,
        params (string Name, string Value)[] values)
    {
        using HttpResponseMessage page = await GetPageAsync(client, pagePath);
        return await SubmitFormAsync(client, page, formAction, values);
    }

    private static async Task<HttpResponseMessage> SubmitFormAsync(
        HttpClient client,
        HttpResponseMessage pageResponse,
        string formAction,
        params (string Name, string Value)[] values)
    {
        IDocument document = await HtmlPage.ParseAsync(pageResponse);
        Dictionary<string, string> fields = HtmlPage.ReadFormFields(document, formAction);
        foreach ((string name, string value) in values)
        {
            fields[name] = value;
        }

        return await client.PostAsync(formAction, new FormUrlEncodedContent(fields));
    }

    private static void AssertRedirect(HttpResponseMessage response, string expectedPath)
    {
        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Uri? location = response.Headers.Location;
        Assert.NotNull(location);
        Uri absoluteLocation = location.IsAbsoluteUri
            ? location
            : new Uri(new Uri("http://localhost"), location);
        Assert.Equal(expectedPath, absoluteLocation.AbsolutePath);
    }

    private static async Task AssertSignedInAsync(HttpClient client, string email)
    {
        using HttpResponseMessage home = await GetPageAsync(client, "/");
        string html = await home.Content.ReadAsStringAsync();
        Assert.Contains("Signed in as", html);
        Assert.Contains(email, html);
    }
}
