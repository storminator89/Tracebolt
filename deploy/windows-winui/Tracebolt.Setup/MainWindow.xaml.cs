using System;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Graphics;

namespace Tracebolt.Setup;

public sealed partial class MainWindow : Window
{
    private enum Step { Choose = 1, Review, Progress, Result }

    private Step _step;
    private bool _closed;

    public MainWindow()
    {
        InitializeComponent();
        Title = "Tracebolt Setup";
        FitInitialWindow();
        Closed += (_, _) => _closed = true;
        ReviewConsent.Checked += ReviewConsentChanged;
        ReviewConsent.Unchecked += ReviewConsentChanged;
        ShowStep(Step.Choose);
        RootLayout.Loaded += (_, _) => UseSampleButton.Focus(FocusState.Programmatic);
    }

    // Use physical pixels for AppWindow, but size the XAML design in DIPs.
    // On a small work area the ScrollViewer remains usable instead of making
    // the initial window larger than the available monitor.
    private void FitInitialWindow()
    {
        var appWindow = AppWindow;
        var display = DisplayArea.GetFromWindowId(appWindow.Id, DisplayAreaFallback.Primary);
        if (display is null)
            return;

        var work = display.WorkArea;
        if (work.Width <= 0 || work.Height <= 0)
            return;

        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var dpi = NativeMethods.GetDpiForWindow(hwnd);
        var scale = dpi == 0 ? 1.0 : dpi / 96.0;
        int width = Math.Min((int)Math.Round(830 * scale), Math.Max(1, work.Width - 24));
        int height = Math.Min((int)Math.Round(660 * scale), Math.Max(1, work.Height - 24));
        appWindow.MoveAndResize(new RectInt32(
            work.X + (work.Width - width) / 2,
            work.Y + (work.Height - height) / 2,
            width,
            height));
    }

    private void ShowStep(Step next)
    {
        _step = next;
        ChooseStep.Visibility = next == Step.Choose ? Visibility.Visible : Visibility.Collapsed;
        ReviewStep.Visibility = next == Step.Review ? Visibility.Visible : Visibility.Collapsed;
        ProgressStep.Visibility = next == Step.Progress ? Visibility.Visible : Visibility.Collapsed;
        ResultStep.Visibility = next == Step.Result ? Visibility.Visible : Visibility.Collapsed;
        (string title, string label) = next switch
        {
            Step.Choose => ("Choose a setup profile", "Profile"),
            Step.Review => ("Review the connection", "Review"),
            Step.Progress => ("Previewing setup", "Progress"),
            _ => ("Preview complete", "Done"),
        };
        HeaderText.Text = title;
        StepText.Text = $"{(int)next} of 4 · {label}";
        StepScroll.ChangeView(null, 0, null, disableAnimation: true);
        StageProgress.Value = (int)next;
        UpdateReviewAction();

        // Event-driven transitions happen after load. Explicitly transfer focus
        // because the previous page's focused control has just been collapsed.
        var target = next switch
        {
            Step.Choose => (Control)UseSampleButton,
            Step.Review => ReviewConsent,
            Step.Result => FinishButton,
            _ => null,
        };
        target?.Focus(FocusState.Programmatic);
    }

    private void ReviewConsentChanged(object sender, RoutedEventArgs e) => UpdateReviewAction();

    private void UpdateReviewAction() =>
        PreviewButton.IsEnabled = _step == Step.Review && ReviewConsent.IsChecked == true;

    private void UseSample_Click(object sender, RoutedEventArgs e)
    {
        if (_step != Step.Choose)
            return;
        ReviewConsent.IsChecked = false;
        ShowStep(Step.Review);
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        if (_step != Step.Review)
            return;
        ReviewConsent.IsChecked = false;
        ShowStep(Step.Choose);
    }

    private async void Preview_Click(object sender, RoutedEventArgs e)
    {
        if (_step != Step.Review || ReviewConsent.IsChecked != true)
            return;

        // Deliberately inert: no real JSON import, UAC, manager, agent, or disk
        // changes. The shipped Go setup remains the only installation path.
        ProgressCaption.Text = "Preparing the sample…";
        ShowStep(Step.Progress);
        await Task.Delay(380);
        if (_closed)
            return;
        ProgressCaption.Text = "Showing what a completed setup looks like…";
        await Task.Delay(560);
        if (_closed)
            return;
        ResultCaption.Text = "Nothing was installed or connected.";
        ShowStep(Step.Result);
    }

    private void Finish_Click(object sender, RoutedEventArgs e)
    {
        if (_step == Step.Result)
            Close();
    }

    private static class NativeMethods
    {
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("user32.dll", ExactSpelling = true)]
        internal static extern uint GetDpiForWindow(IntPtr hwnd);
    }
}
