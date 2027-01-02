using AngleSharp;
using AngleSharp.Dom;

namespace BreachScreening.Password.AspNetCore.Identity.Mvc.Tests;

internal static class HtmlPage
{
    public static async Task<IDocument> ParseAsync(HttpResponseMessage response)
    {
        string html = await response.Content.ReadAsStringAsync();
        IBrowsingContext context = BrowsingContext.New(AngleSharp.Configuration.Default);
        return await context.OpenAsync(request => request.Content(html));
    }

    public static Dictionary<string, string> ReadFormFields(IDocument document, string action)
    {
        IElement form = document.QuerySelector($"form[action='{action}']")
            ?? throw new InvalidOperationException($"Form with action '{action}' was not found.");

        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (IElement input in form.QuerySelectorAll("input[name]"))
        {
            string? name = input.GetAttribute("name");
            if (name is not null)
            {
                fields[name] = input.GetAttribute("value") ?? string.Empty;
            }
        }

        return fields;
    }
}
