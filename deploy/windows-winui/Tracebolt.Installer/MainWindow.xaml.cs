using System;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security;
using System.Threading.Tasks;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.Windows.Storage.Pickers;
using Windows.Graphics;

namespace Tracebolt.Installer;

public sealed partial class MainWindow : Window
{
    private enum View { Input, Review, Remove, Progress, Result }

    private readonly DispatcherQueueTimer _poll;
    private SetupBridge? _bridge;
    private SetupState _state = new();
    private View _view;
    private bool _initialized;
    private bool _mutationEnabled;
    private bool _selecting;
    private bool _closed;
    private bool _sessionEndGuardReady;
    private readonly SessionEndGuard.WindowProcedure _sessionProcedure;

    public MainWindow()
    {
        InitializeComponent();
        FitInitialWindow();
        _poll = DispatcherQueue.CreateTimer();
        _poll.Interval = TimeSpan.FromMilliseconds(250);
        _poll.Tick += (_, _) => Poll();
        _sessionProcedure = OnSessionMessage;
        var hwnd = WinRT.Interop.WindowNative.GetWindowHandle(this);
        _sessionEndGuardReady = SessionEndGuard.Attach(hwnd, _sessionProcedure);
        RootLayout.Loaded += (_, _) => InitializeSetup();
        AppWindow.Closing += (_, e) =>
        {
            // WinUI can close only after the Go worker returns. Cancellation
            // does not force termination or claim that state was rolled back.
            if (_state.Busy)
            {
                e.Cancel = true;
                CancelActive();
            }
        };
        Closed += (_, _) =>
        {
            _closed = true;
            _poll.Stop();
            FullPathBox.Text = "";
        };
        Render(View.Input, moveFocus: false);
    }

    private void InitializeSetup()
    {
        if (_initialized)
            return;
        _initialized = true;
        try
        {
            _bridge = new SetupBridge();
            var reply = _bridge.Exchange(new { op = "init" });
            Update(reply);
            if (!reply.Ok)
            {
                _bridge = null;
                ShowStatus(StartupStatus, "Setup core unavailable", Explain(reply.Code), InfoBarSeverity.Error);
            }
            else if (!_mutationEnabled)
                ShowStatus(StartupStatus, "Review only", "No manager connection or service changes.", InfoBarSeverity.Informational);
        }
        catch (ElevatedSetupException)
        {
            ShowStatus(StartupStatus, "Close elevated setup", "Do not run this unpackaged development build as administrator.", InfoBarSeverity.Error);
        }
        catch (CoreAccessException)
        {
            ShowStatus(StartupStatus, "Windows blocked the setup core", "Ask an administrator to check package access and policy.", InfoBarSeverity.Error);
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
        {
            ShowStatus(StartupStatus, "Windows privileges could not be verified", "Open this preview from a standard Windows session.", InfoBarSeverity.Error);
        }
        catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException or System.IO.IOException)
        {
            ShowStatus(StartupStatus, "Setup core unavailable", Explain("bridge_unavailable"), InfoBarSeverity.Error);
        }
        Render(View.Input);
    }

    private static string Explain(string? code) => code switch
    {
        "package_invalid" => "This build is missing a verified agent package.",
        "distribution_unverified" => "Install and removal require a verified installation package.",
        "file_busy" => "The file is in use. Close it and choose it again.",
        "file_permission" => "Windows denied access. Choose a local file this account can already read.",
        "file_missing" => "The selected file is no longer available.",
        "profile_invalid" => "Download a new configuration from Devices in Tracebolt and choose that file.",
        "selection_rejected" => "Choose a regular public JSON file on a local drive. Links and network shares are not accepted.",
        "invalid_request" => "Check the selection and review all required decisions.",
        "transition_rejected" or "invalid_state" => "This action is not available in the current step.",
        _ => "The setup core did not return a confirmed result.",
    };

    private void Update(SetupReply reply)
    {
        if (reply.State is not null)
            _state = reply.State;
        _mutationEnabled = _sessionEndGuardReady && reply.MutationEnabled;
        if (_state.Busy && !_poll.IsRunning)
            _poll.Start();
    }

    private async void Browse_Click(object sender, RoutedEventArgs e)
    {
        if (_bridge is null || _selecting || _state.Attempted)
            return;
        _selecting = true;
        bool selected = false;
        RefreshActions();
        try
        {
            var picker = new FileOpenPicker(AppWindow.Id);
            picker.FileTypeFilter.Add(".json");
            var picked = await picker.PickSingleFileAsync();
            if (!_closed && picked is not null)
                selected = await SelectPath(picked.Path);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException or SecurityException)
        {
            if (!_closed)
                ShowStatus(SelectionStatus, "File picker unavailable", "Use the full local path below.", InfoBarSeverity.Warning);
        }
        finally
        {
            FinishSelection(selected, BrowseButton);
        }
    }

    private async void UsePath_Click(object sender, RoutedEventArgs e)
    {
        if (_bridge is null || _selecting || _state.Attempted)
            return;
        string path = FullPathBox.Text;
        FullPathBox.Text = "";
        if (string.IsNullOrWhiteSpace(path))
            return;
        _selecting = true;
        RefreshActions();
        bool selected = false;
        try { selected = await SelectPath(path); }
        finally { FinishSelection(selected, FullPathBox); }
    }

    private void FinishSelection(bool selected, Control retryControl)
    {
        _selecting = false;
        if (_closed)
            return;
        // Render after releasing the busy guard. Disabled controls cannot take
        // keyboard focus, and the picker may have been cancelled or rejected.
        Render(View.Input, moveFocus: false);
        // An explicit choice already requests a local review in the dev host.
        // Never auto-advance a discovered file or a mutation-capable session.
        if (selected && !_mutationEnabled && ReviewButton.IsEnabled && ReviewSelection())
            return;
        Control next = selected && ReviewButton.IsEnabled ? ReviewButton : retryControl;
        if (!next.Focus(FocusState.Programmatic))
            BrowseButton.Focus(FocusState.Programmatic);
    }

    private async Task<bool> SelectPath(string path)
    {
        var bridge = _bridge;
        if (bridge is null)
            return false;
        var reply = await Task.Run(() => bridge.Exchange(new { op = "select", path }));
        if (_closed)
            return false;
        Update(reply);
        bool selected = reply.Ok && reply.State?.Selected == true;
        SelectionStatus.IsOpen = false;
        if (!selected)
        {
            // A rejected or missing bridge response cannot confirm the old
            // profile as the user's new selection. Require a fresh selection.
            _state = new SetupState();
            ShowStatus(SelectionStatus, "File could not be opened", Explain(reply.Code), InfoBarSeverity.Error);
        }
        return selected;
    }

    private void Review_Click(object sender, RoutedEventArgs e) => ReviewSelection();

    private bool ReviewSelection()
    {
        if (_bridge is null || !_state.Selected || _selecting)
            return false;
        var reply = _bridge.Exchange(new { op = "review" });
        Update(reply);
        if (reply.Ok && _state.Page == "review")
        {
            ResetConsent();
            ReviewStatus.IsOpen = false;
            ScopeDetails.IsExpanded = false;
            Render(View.Review);
            return true;
        }
        ShowStatus(SelectionStatus, "Review unavailable", Explain(reply.Code), InfoBarSeverity.Error);
        return false;
    }

    private void Back_Click(object sender, RoutedEventArgs e)
    {
        if (_view == View.Remove)
        {
            ResetConsent();
            Render(View.Input);
        }
        else if (_view == View.Review && _bridge is not null)
        {
            var reply = _bridge.Exchange(new { op = "back" });
            Update(reply);
            if (!reply.Ok)
                return;
            ResetConsent();
            Render(View.Input);
        }
    }

    private void Install_Click(object sender, RoutedEventArgs e)
    {
        if (_bridge is null || !_mutationEnabled || _selecting || !CanInstall())
            return;
        var reply = _bridge.Exchange(new
        {
            op = "install", scope = ScopeConsent.IsChecked == true, service = ServiceConsent.IsChecked == true,
            identity = IdentityConsent.IsChecked == true, compared = ComparedConsent.IsChecked == true,
            http = _state.Trust?.HttpTest == true && HttpConsent.IsChecked == true,
            renewal = _state.Trust?.AutomaticRenewal == true && RenewalConsent.IsChecked == true,
        });
        ShowOperation(reply);
    }

    private void Remove_Click(object sender, RoutedEventArgs e)
    {
        if (!_mutationEnabled || _state.Attempted || _selecting)
            return;
        ResetConsent();
        RemovalStatus.IsOpen = false;
        Render(View.Remove);
    }

    private void ConfirmRemoval_Click(object sender, RoutedEventArgs e)
    {
        if (!_mutationEnabled || _bridge is null || _view != View.Remove || RemovalConsent.IsChecked != true)
            return;
        ShowOperation(_bridge.Exchange(new { op = "remove", confirmed = true }));
    }

    private void ShowOperation(SetupReply reply)
    {
        Update(reply);
        if (reply.Ok && (_state.Busy || _state.Finished))
        {
            Render(_state.Busy ? View.Progress : View.Result);
            return;
        }
        ResetConsent();
        var previous = _view == View.Remove ? View.Remove : _state.Page == "review" ? View.Review : View.Input;
        Render(previous);
        var errorBar = previous == View.Remove ? RemovalStatus : previous == View.Review ? ReviewStatus : SelectionStatus;
        ShowStatus(errorBar, "Operation did not start", Explain(reply.Code), InfoBarSeverity.Error);
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => CancelActive();
    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void CancelActive()
    {
        if (_bridge is null || !_state.Busy || _state.CancelRequested)
            return;
        Update(_bridge.Exchange(new { op = "cancel" }));
        Render(_state.Finished ? View.Result : View.Progress, moveFocus: _state.Finished);
    }

    private IntPtr OnSessionMessage(IntPtr window, uint message, UIntPtr wParam, IntPtr lParam,
                                   UIntPtr subclass, UIntPtr reference)
    {
        if (message == SessionEndGuard.QueryEndSession && _state.Busy)
        {
            // Reject this session-end query while the coordinator releases its
            // console and receipt lease. Do not infer Windows actually ended.
            if (_bridge is not null)
                Update(_bridge.Exchange(new { op = "sessionEnd" }));
            return IntPtr.Zero;
        }
        if (message == SessionEndGuard.Destroy)
            SessionEndGuard.Detach(window, _sessionProcedure);
        return SessionEndGuard.Forward(window, message, wParam, lParam);
    }

    private void Poll()
    {
        if (_bridge is null || _closed)
            return;
        var reply = _bridge.Exchange(new { op = "poll" });
        Update(reply);
        if (_state.Finished)
        {
            _poll.Stop();
            Render(View.Result);
        }
        else if (_state.Busy)
            Render(View.Progress, moveFocus: false);
    }

    private void ResetConsent()
    {
        ScopeConsent.IsChecked = ServiceConsent.IsChecked = IdentityConsent.IsChecked = ComparedConsent.IsChecked =
            HttpConsent.IsChecked = RenewalConsent.IsChecked = RemovalConsent.IsChecked = false;
    }

    private bool CanInstall() =>
        _view == View.Review && !_state.Attempted && _state.Trust is { } trust &&
        ScopeConsent.IsChecked == true && ServiceConsent.IsChecked == true &&
        IdentityConsent.IsChecked == true && ComparedConsent.IsChecked == true &&
        (trust.HttpTest == (HttpConsent.IsChecked == true)) &&
        (trust.AutomaticRenewal == (RenewalConsent.IsChecked == true));

    private void ConsentChanged(object sender, RoutedEventArgs e)
    {
        if (_initialized)
            RefreshActions();
    }

    private void RefreshActions()
    {
        BrowseButton.IsEnabled = UsePathButton.IsEnabled = _bridge is not null && !_selecting && !_state.Attempted;
        ReviewButton.IsEnabled = _state.Selected && !_selecting && !_state.Attempted;
        InstallButton.IsEnabled = _mutationEnabled && CanInstall();
        RemoveButton.IsEnabled = _mutationEnabled && !_selecting && !_state.Attempted;
        ConfirmRemovalButton.IsEnabled = _mutationEnabled && RemovalConsent.IsChecked == true;
        CancelButton.IsEnabled = _state.Busy && !_state.CancelRequested;
    }

    private void Render(View next, bool moveFocus = true)
    {
        _view = next;
        ChooseStep.Visibility = ToVisibility(next == View.Input);
        ReviewStep.Visibility = ToVisibility(next == View.Review);
        RemovalStep.Visibility = ToVisibility(next == View.Remove);
        ProgressStep.Visibility = ToVisibility(next == View.Progress);
        ResultStep.Visibility = ToVisibility(next == View.Result);
        ModeLabel.Text = _mutationEnabled ? "Windows Setup" : "Local review";
        StageProgress.Maximum = _mutationEnabled ? 4 : 2;
        InstallConsents.Visibility = InstallButton.Visibility = RemoveButton.Visibility =
            HttpConsent.Visibility = RenewalConsent.Visibility = CancelWarning.Visibility = ToVisibility(_mutationEnabled);
        ReviewDoneButton.Visibility = ToVisibility(!_mutationEnabled);
        ReadOnlyReview.IsOpen = next == View.Review && !_mutationEnabled;
        (HeaderText.Text, StepText.Text, StageProgress.Value) = next switch
        {
            View.Input when !_mutationEnabled => ("Choose a configuration", "1 of 2 · Choose file", 1.0),
            View.Review when !_mutationEnabled => ("Check your manager", "2 of 2 · Review", 2.0),
            View.Input => ("Choose a setup profile", "1 of 4 · Profile", 1.0),
            View.Review => ("Review setup", "2 of 4 · Review", 2.0),
            View.Remove => ("Remove the service", "2 of 4 · Review", 2.0),
            View.Progress => ("Setup in progress", "3 of 4 · Progress", 3.0),
            _ => ("Setup result", "4 of 4 · Result", 4.0),
        };

        SelectionText.Text = _state.SelectedSource switch
        {
            "embedded" => "Included with Setup",
            "adjacent" => "Detected next to Setup",
            "file" => "File selected",
            _ => "Tracebolt → Devices → Windows",
        };
        ReadAdminText.Text = _state.ReadAdmin ? "Read admin · 21 read scopes" : "Windows inventory";
        ReadAdminNotice.Visibility = ToVisibility(_state.ReadAdmin);
        if (_state.Trust is { } t)
        {
            ProfileText.Text = ReadAdminText.Text;
            ManagerText.Text = t.ManagerId ?? "";
            EnrollmentOriginText.Text = t.EnrollmentOrigin ?? "";
            AgentOriginText.Text = t.AgentOrigin ?? "";
            FingerprintsText.Text = string.Join(Environment.NewLine, (t.Fingerprints ?? [])
                .Select((value, index) => $"Trust SHA-256 {index + 1}  {value}"));
            PairingNote.Text = t.AutomaticPairing
                ? "No invitation token needed. Compare both device values in Tracebolt before approving."
                : "Enter the invitation only in the installer's private prompt. Compare both device values before approving.";
            PairingNote.Visibility = ToVisibility(_mutationEnabled);
            ScopeText.Text = _state.Disclosure ?? "";
            ProvenanceText.Text = _state.Provenance ?? "";
            HttpDisclosureText.Text = _state.HttpDisclosure ?? "";
            RenewalDisclosureText.Text = _state.RenewalDisclosure ?? "";
            HttpSection.Visibility = ToVisibility(t.HttpTest);
            RenewalSection.Visibility = ToVisibility(t.AutomaticRenewal);
        }
        ActivityRing.IsActive = _state.Busy;
        var progress = _state.Progress?.LastOrDefault() ?? "Preparing Setup…";
        ProgressCaption.Text = _state.Trust?.AutomaticPairing == true
            ? progress.Replace(" | ", Environment.NewLine + Environment.NewLine) : progress;
        OperationNote.Text = _state.Note ?? "";
        if (next == View.Result)
        {
            switch (_state.Outcome)
            {
                case "start_requested":
                    ShowStatus(ResultStatus, "Service start requested", "First report and startup after reboot are not verified.", InfoBarSeverity.Informational);
                    break;
                case "removal_confirmed":
                    ShowStatus(ResultStatus, "Service removed", "Files and identity were kept. Manager trust was not revoked.", InfoBarSeverity.Success);
                    break;
                default:
                    ShowStatus(ResultStatus, "Setup did not complete", "Keep the existing state. No automatic retry or rollback occurred.", InfoBarSeverity.Error);
                    break;
            }
            ResultCaption.Text = _state.Note ?? "";
            ResultDetails.Text = string.Join(Environment.NewLine, _state.Progress ?? []);
            ResultDetailsSection.Visibility = ToVisibility(ResultDetails.Text.Length > 0);
        }
        RefreshActions();
        if (!moveFocus)
            return;
        StepScroll.ChangeView(null, 0, null, disableAnimation: true);
        Control focus = next switch
        {
            View.Input => ReviewButton.IsEnabled ? ReviewButton : BrowseButton.IsEnabled ? BrowseButton : CloseButton,
            View.Review => _mutationEnabled ? ScopeConsent : ScopeDetails,
            View.Remove => RemovalConsent,
            View.Progress => CancelButton,
            _ => FinishButton,
        };
        focus.Focus(FocusState.Programmatic);
        if (next == View.Review && !_mutationEnabled)
            StepScroll.ChangeView(null, 0, null, disableAnimation: true);
    }

    private void FitInitialWindow()
    {
        var display = DisplayArea.GetFromWindowId(AppWindow.Id, DisplayAreaFallback.Primary);
        if (display is null)
            return;
        var rect = display.WorkArea;
        if (rect.Width <= 0 || rect.Height <= 0)
            return;
        var dpi = GetDpiForWindow(WinRT.Interop.WindowNative.GetWindowHandle(this));
        double scale = dpi == 0 ? 1.0 : dpi / 96.0;
        int width = Math.Min((int)Math.Round(830 * scale), Math.Max(1, rect.Width - 24));
        int height = Math.Min((int)Math.Round(660 * scale), Math.Max(1, rect.Height - 24));
        AppWindow.MoveAndResize(new RectInt32(
            rect.X + (rect.Width - width) / 2, rect.Y + (rect.Height - height) / 2, width, height));
    }

    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern uint GetDpiForWindow(IntPtr window);

    private static Visibility ToVisibility(bool show) => show ? Visibility.Visible : Visibility.Collapsed;

    private static void ShowStatus(InfoBar bar, string title, string message, InfoBarSeverity severity)
    {
        bar.Title = title;
        bar.Message = message;
        bar.Severity = severity;
        bar.IsOpen = true;
    }
}
