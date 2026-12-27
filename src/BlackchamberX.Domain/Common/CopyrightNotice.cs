namespace BlackchamberX.Domain.Common;

/// <summary>
/// The copyright and terms page shown before Blackchamber-X can be used (web console, desktop app and CLI).
/// One source of text, linked into the desktop client so every surface shows the same words.
/// </summary>
public static class CopyrightNotice
{
    /// <summary>Bump when the text changes, so people accept the new version.</summary>
    public const string Version = "2026-12-26";

    /// <summary>Page title.</summary>
    public const string Title = "Blackchamber-X — Copyright and terms of use";

    /// <summary>Copyright line.</summary>
    public const string Owner = "Copyright (c) 2026 Rakesh Kumar <rakkarajput@gmail.com>. All rights reserved.";

    /// <summary>The page body as (heading, text) sections, written for this product's own features.</summary>
    public static readonly IReadOnlyList<(string Heading, string Text)> Sections =
    [
        ("Proprietary software",
         "Blackchamber-X — its source code, compiled binaries, the bcxcore C++ engine, the in-house GPT trainer, " +
         "the security lab content, the web console, the desktop app and the clms command line — is proprietary. " +
         "No right to copy, modify, distribute, sublicense, sell, host for others or reverse-engineer it is granted " +
         "without the written permission of Rakesh Kumar."),
        ("Models and data you bring",
         "You keep the rights to your documents, datasets, recordings and the models you train. GGUF models, Whisper, " +
         "Piper voices and other models you import keep their own licences; you are responsible for following them. " +
         "Third-party components keep their own licences, listed in the README."),
        ("Security lab: authorised testing only",
         "The security testing lab sends attack prompts (prompt injection, data leakage, excessive agency and others). " +
         "Run it only against agents, models and bots you own or have written permission to test. Outside bots are " +
         "reached only through the studio's egress policy, and every run is written to the audit log."),
        ("Browser agent",
         "The browser agent opens only the hosts on its allow-list. Use it only on sites you are allowed to automate."),
        ("Encryption and passwords",
         "Data at rest is sealed with AES-256-GCM, secrets with a hybrid of ML-KEM-1024 and AES-256-GCM where the host " +
         "supports it, and share records and releases are signed with ML-DSA-87. Passwords for .bcx files and share " +
         "links are never stored: if you lose one, the file cannot be recovered."),
        ("Tamper protection",
         "Signed releases check every binary at start-up. If anything was modified, Blackchamber-X refuses to start " +
         "and exits; it never deletes or damages files."),
        ("No warranty",
         "The software is provided as is, without warranty of any kind. Model answers can be wrong; check important " +
         "results before you rely on them. By choosing Accept you agree to these terms. Choose Exit to close the app.")
    ];

    /// <summary>The whole page as plain text.</summary>
    /// <remarks>How it works: Title, copyright line, then each heading and paragraph. Purpose: CLI `clms copyright` and the desktop window.</remarks>
    public static string AsText() =>
        $"{Title}\n{Owner}\n\n" + string.Join("\n\n", Sections.Select(s => $"{s.Heading}\n{s.Text}")) + $"\n\nTerms version {Version}";
}
