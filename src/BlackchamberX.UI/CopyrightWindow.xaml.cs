using System.IO;
using System.Windows;
using System.Windows.Controls;
using BlackchamberX.Domain.Common;

namespace BlackchamberX.UI;

/// <summary>
/// The copyright and terms page. It opens before sign-in until the current terms version is accepted; Accept
/// continues, Exit closes the app. It can be opened again from the main window, then with a Close button.
/// </summary>
public partial class CopyrightWindow : Window
{
    private static readonly string AcceptedPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "BlackchamberX", "copyright-accepted.txt");

    /// <summary>Creates the copyright window.</summary>
    /// <remarks>How it works: Fills the title, owner line and each section from CopyrightNotice; in view-only mode Accept becomes Close and Exit is hidden. Purpose: Same text as the web console and the CLI.</remarks>
    public CopyrightWindow(bool viewOnly = false)
    {
        InitializeComponent();
        TxtTitle.Text = CopyrightNotice.Title;
        TxtOwner.Text = CopyrightNotice.Owner;
        TxtVersion.Text = "Terms version " + CopyrightNotice.Version;
        foreach (var (heading, text) in CopyrightNotice.Sections)
        {
            PnlSections.Children.Add(new TextBlock { Text = heading, FontWeight = FontWeights.SemiBold, FontSize = 14, Margin = new Thickness(0, 10, 0, 4), Foreground = (System.Windows.Media.Brush)FindResource("TextLight"), TextWrapping = TextWrapping.Wrap });
            PnlSections.Children.Add(new TextBlock { Text = text, FontSize = 13, Foreground = (System.Windows.Media.Brush)FindResource("TextMuted"), TextWrapping = TextWrapping.Wrap });
        }
        if (viewOnly)
        {
            TxtAccept.Text = "Close";
            BtnExit.Visibility = Visibility.Collapsed;
        }
    }

    /// <summary>Checks whether the current terms were accepted on this computer.</summary>
    /// <remarks>How it works: Compares the saved version with CopyrightNotice.Version; any read error counts as not accepted. Purpose: Show the page again when the terms change.</remarks>
    public static bool IsAccepted()
    {
        try { return File.Exists(AcceptedPath) && File.ReadAllText(AcceptedPath).Trim() == CopyrightNotice.Version; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>Accepts the terms and continues.</summary>
    /// <remarks>How it works: Saves the terms version (best effort) and closes with DialogResult true. Purpose: Accept button.</remarks>
    private void BtnAccept_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(AcceptedPath)!);
            File.WriteAllText(AcceptedPath, CopyrightNotice.Version);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* asked again next start */ }
        DialogResult = true;
    }

    /// <summary>Leaves without accepting.</summary>
    /// <remarks>How it works: Closes with DialogResult false, which shuts the app down. Purpose: Exit button.</remarks>
    private void BtnExit_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
