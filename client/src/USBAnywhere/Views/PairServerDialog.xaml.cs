using System.Windows;
using System.Windows.Controls;
using USBAnywhere.Services;
using USBAnywhere.Services.Interfaces;

namespace USBAnywhere.Views;

public partial class PairServerDialog : Window
{
    private readonly IConfigService _config;
    private readonly ILocalizationService _localization;
    private readonly string _language;

    private readonly UsbipService _usbip;
    private readonly SecurePairing _secure;
    private string TextFor(string key) => _localization.GetText("secure_" + key, _language);

    public string? PairedHost { get; private set; }

    public PairServerDialog(
        IConfigService config,
        UsbipService usbip,
        string? initialHost = null,
        ILocalizationService? localization = null,
        string language = "es")
    {
        _config = config;
        _usbip = usbip;
        _secure = config.Secure ?? throw new InvalidOperationException();
        _localization = localization ?? new LocalizationService();
        _language = string.IsNullOrWhiteSpace(language) ? "es" : language;

        InitializeComponent();
        FlowDirection = LocalizationService.GetFlowDirection(_language);
        ApplyLocalization();

        txtHost.Text = _secure.Phone?.Host ?? initialHost?.Trim() ?? "";
        phonePin.Text = _secure.Phone?.ServerPin ?? "";
        LoadIdentity();
    }

    private void LoadIdentity(bool replace = false)
    {
        legacy.IsEnabled = _secure.Phone == null;
        forget.IsEnabled = _secure.Phone != null;
        approve.Content = TextFor(_secure.Phone == null ? "approve" : "reapprove");
        rotate.IsEnabled = SecureIdentity.Supported;
        pcPin.Text = "";
        approve.IsEnabled = copy.IsEnabled = false;
        if (!SecureIdentity.Supported)
        {
            txtPairStatus.Text = TextFor("unsupported");
            return;
        }
        try
        {
            using var cert = SecureIdentity.Open(_secure.Phone == null, replace);
            pcPin.Text = SecureIdentity.Fingerprint(cert);
            approve.IsEnabled = copy.IsEnabled = SecureIdentity.Matches(cert, pcPin.Text, SecureIdentity.ClientRole);
            txtPairStatus.Text = TextFor(approve.IsEnabled ? _secure.State.ToString() : "identity_error");
        }
        catch (Exception)
        {
            txtPairStatus.Text = TextFor("identity_error");
        }
    }

    private void ResetApproval(object sender, TextChangedEventArgs e)
    {
        if (confirm != null) confirm.IsChecked = false;
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        try { System.Windows.Clipboard.SetText(pcPin.Text); }
        catch (System.Runtime.InteropServices.COMException) { pcPin.SelectAll(); pcPin.Focus(); }
    }

    private void Legacy_Click(object sender, RoutedEventArgs e)
    {
        bool useLegacy = legacy.IsChecked == true;
        legacyPanel.Visibility = useLegacy ? Visibility.Visible : Visibility.Collapsed;
        securePanel.Visibility = useLegacy ? Visibility.Collapsed : Visibility.Visible;
        heading.Text = TextFor(useLegacy ? "legacy" : "title");
        lblHost.Text = useLegacy ? _localization.GetText("pair_host_label", _language) : TextFor("address");
        confirm.IsChecked = false;
        txtPairStatus.Text = "";
        txtHost.Clear();
    }

    private async void Approve_Click(object sender, RoutedEventArgs e)
    {
        if (confirm.IsChecked != true)
        {
            txtPairStatus.Text = TextFor("invalid");
            return;
        }
        IsEnabled = false;
        try
        {
            await new PairingClientService(_config).ApproveAsync(_usbip, txtHost.Text.Trim(), phonePin.Text, pcPin.Text);
            PairedHost = _secure.Phone!.Host;
            DialogResult = true;
        }
        catch (FormatException) { txtPairStatus.Text = TextFor("invalid"); }
        catch (System.Security.Authentication.AuthenticationException) { txtPairStatus.Text = TextFor("identity_error"); }
        catch (Exception) { txtPairStatus.Text = TextFor("save_error"); }
        finally { IsEnabled = true; }
    }

    private async void Forget_Click(object sender, RoutedEventArgs e)
    {
        IsEnabled = false;
        try
        {
            await _usbip.ChangeTrustAsync(null);
            DialogResult = true;
        }
        catch (Exception) { txtPairStatus.Text = TextFor("save_error"); }
        finally { IsEnabled = true; }
    }

    private async void Rotate_Click(object sender, RoutedEventArgs e)
    {
        if (System.Windows.MessageBox.Show(this, TextFor("replace_warning"), Title,
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) return;
        IsEnabled = false;
        try
        {
            await _usbip.ChangeTrustAsync(null);
            confirm.IsChecked = false;
            phonePin.Clear();
            LoadIdentity(replace: true);
        }
        catch (Exception) { txtPairStatus.Text = TextFor("save_error"); }
        finally { IsEnabled = true; }
    }

    private void ApplyLocalization()
    {
        Title = heading.Text = TextFor("title");
        instructions.Text = TextFor("instructions");
        pcLabel.Text = TextFor("pc");
        phoneLabel.Text = TextFor("phone");
        copy.Content = TextFor("copy");
        confirmText.Text = TextFor("confirm");
        forget.Content = TextFor("forget");
        rotate.Content = TextFor("rotate");
        legacy.Content = TextFor("legacy");
        legacyWarning.Text = TextFor("legacy_warning");
        lblUa2Token.Text = _localization.GetText("pair_ua2_label", _language);
        lblHost.Text = TextFor("address");
        lblCode.Text = _localization.GetText("pair_code_label", _language);
        chkUseTls.Content = TextFor("legacy_tls");
        btnCancel.Content = _localization.GetText("pair_btn_cancel", _language);
        btnPairNow.Content = _localization.GetText("pair_btn_confirm", _language);
    }

    private void TxtUa2Token_TextChanged(object sender, TextChangedEventArgs e)
    {
        var parsed = PairingClientService.ParseUa2Token(txtUa2Token.Text);
        if (parsed == null)
        {
            return;
        }

        txtHost.Text = parsed.Value.Host;
        txtCode.Text = parsed.Value.Code;
        chkUseTls.IsChecked = parsed.Value.TlsPort > 0 && !string.IsNullOrWhiteSpace(parsed.Value.TlsFingerprint);
        txtPairStatus.Text = string.Format(
            _localization.GetText("pair_status_ua2_valid", _language),
            parsed.Value.ServerName,
            parsed.Value.Host);
    }

    private async void BtnPairNow_Click(object sender, RoutedEventArgs e)
    {
        btnPairNow.IsEnabled = false;
        txtPairStatus.Text = _localization.GetText("pair_status_pairing", _language);
        try
        {
            var host = txtHost.Text.Trim();
            var code = txtCode.Text.Trim();
            var svc = new PairingClientService(_config);
            var (ok, entry, msg) = await svc.PairWithServerAsync(host, code);
            if (!ok || entry == null)
            {
                txtPairStatus.Text = $"Error: {msg}";
                return;
            }

            if (chkUseTls.IsChecked != true)
            {
                var cfg = _config.Load();
                var saved = cfg.PairedServers.FirstOrDefault(s => string.Equals(s.Host, entry.Host, StringComparison.OrdinalIgnoreCase));
                if (saved != null)
                {
                    saved.UseTls = false;
                    _config.Save(cfg);
                }
            }

            PairedHost = entry.Host;
            var fpPreview = string.IsNullOrEmpty(entry.TlsFingerprint) ? "N/A" : entry.TlsFingerprint[..Math.Min(16, entry.TlsFingerprint.Length)];
            txtPairStatus.Text = string.Format(
                _localization.GetText("pair_status_paired", _language),
                entry.ServerName,
                fpPreview);
            DialogResult = true;
            Close();
        }
        finally
        {
            btnPairNow.IsEnabled = true;
        }
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
