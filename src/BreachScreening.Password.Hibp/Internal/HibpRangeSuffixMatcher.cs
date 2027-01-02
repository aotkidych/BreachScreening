namespace BreachScreening.Password.Hibp.Internal;

internal sealed class HibpRangeSuffixMatcher
{
    // Longest valid line: suffix (up to 39 chars) + ':' + int count (up to 10 digits) = 50 chars.
    internal const int MaxLineLength = 128;

    // 1 MiB (~10x padded HIBP responses). Keep in sync with
    internal const int MaxResponseChars = 1024 * 1024;

    public async Task<PasswordScreeningResult> MatchAsync(Stream responseStream, string suffix, CancellationToken cancellationToken)
    {
        // leaveOpen keeps stream ownership with the caller.
        using var reader = new StreamReader(responseStream, leaveOpen: true);

        char[] chunk = new char[4096];
        var state = new SuffixMatchState(suffix);

        int read;
        while ((read = await reader.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
        {
            // Oversized bodies are invalid responses, not parsed/truncated.
            if (!state.TryAppend(chunk.AsSpan(0, read)))
            {
                return SuffixMatchState.InvalidResponseResult;
            }
        }

        return state.Complete();
    }
}
