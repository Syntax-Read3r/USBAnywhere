using Microsoft.Extensions.Logging;
using System.Collections.Concurrent;
using System.IO;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using USBAnywhere.Models;

namespace USBAnywhere.Services;

public partial class UsbipService : IDisposable
{
    private SecurePairing? Secure => _configService?.Secure;
    private readonly SemaphoreSlim _attachGate = new(1);
    private readonly ConcurrentDictionary<int, TlsTunnelBridge.ImportBridge> _imports = new();
    private volatile bool _changingTrust;

    // The test adapter substitutes just the socket destination and the signed driver.
    internal Func<SecureProfile, X509Certificate2, CancellationToken, Task<SslStream>> OpenChannel { get; init; } =
        (p, leaf, ct) => TlsTunnelBridge.AuthenticateAsync(p.Host, TlsTunnelBridge.SecurePort, p.ServerPin, leaf, ct);

    internal interface IDriverAdapter
    {
        Task<int?> NativeAsync(string host, string service, string bus, bool once, CancellationToken ct);
        Task<int> CliAsync(IReadOnlyList<string> arguments, CancellationToken ct);
        List<ConnectedDevice> ReadPorts();
        void Detach(int port);
    }

    internal IDriverAdapter? DriverAdapter { get; init; }

    internal bool ForbidLegacy(string host) => _changingTrust || Secure?.ForbidLegacy(host) == true;

    internal async Task ChangeTrustAsync(SecureProfile? next)
    {
        var secure = Secure ?? throw new InvalidOperationException();
        _changingTrust = true;
        try
        {
            // Invalidate outstanding handshakes first. Do not wait on a blocked
            // driver while it still has a working tunnel.
            secure.Change(null, next?.Host);
            await _attachGate.WaitAsync();
            try
            {
                var active = _imports.Values.ToArray();
                foreach (var bridge in active) bridge.Dispose();
                await Task.WhenAll(active.Select(b => b.Released.Task)).WaitAsync(TimeSpan.FromSeconds(15));
                foreach (var bridge in _tlsBridges.Values) bridge.Dispose();
                _tlsBridges.Clear();
                _knownDevices.Clear();
                _portBindings.Clear();
                if (next == null) return;
                if (DriverAdapter == null)
                {
                    var persisted = VhciNativeClient.TryGetPersistentDevices();
                    if (!persisted.InterfaceAvailable && !await _driverService.IsDriverInstalledAsync())
                    {
                        // Pairing and DEVLIST work even before a driver is installed.
                        secure.Change(next);
                        return;
                    }
                    if (!persisted.InterfaceAvailable || persisted.Win32Error != 0 || persisted.Devices.Count != 0)
                        throw new InvalidOperationException("Remove kernel boot attachments before pairing.");
                    var stop = VhciNativeClient.TryStopAttachAttempts();
                    if (!stop.InterfaceAvailable || stop.Win32Error != 0)
                        throw new InvalidOperationException("Could not stop driver retries.");
                    await DetachAllConnectedDevicesAsync();
                    if (VhciNativeClient.TryGetImportedDevices() is not { Count: 0 })
                        throw new InvalidOperationException("Disconnect existing USB/IP sessions before pairing.");
                }
                secure.Change(next);
            }
            finally { _attachGate.Release(); }
        }
        finally { _changingTrust = false; }
    }

    private async Task<List<UsbDevice>> ListSecureAsync(SecureProfile phone, CancellationToken ct)
    {
        var trust = Secure!;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, trust.Lifetime);
        deadline.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            trust.Report(phone, SecureState.Connecting);
            using var leaf = trust.OpenIdentity(phone);
            using var tls = await OpenChannel(phone, leaf, deadline.Token);
            var devices = await SecureUsbip.ListAsync(tls, phone.Host, deadline.Token);
            deadline.Token.ThrowIfCancellationRequested();
            if (!ReferenceEquals(trust.Phone, phone)) return [];
            foreach (var device in devices)
                _knownDevices[BuildDeviceKey(phone.Host, device.BusId)] = (device.HardwareId, device.Revision);
            trust.Report(phone, _imports.IsEmpty ? SecureState.Verified : SecureState.Attached);
            return devices;
        }
        catch (Exception ex)
        {
            ReportSecureFailure(phone, ex);
            return [];
        }
    }

    private void ReportSecureFailure(SecureProfile phone, Exception ex)
    {
        var permanent = ex is AuthenticationException or PlatformNotSupportedException or System.Security.Cryptography.CryptographicException ||
            ex.InnerException is AuthenticationException;
        Secure!.Report(phone, permanent ? SecureState.TrustFailed : SecureState.Failed);
        _logger.LogWarning("Secure USB/IP operation failed ({Type}).", ex.GetType().Name);
    }

    private async Task<OperationResult> AttachSecureAsync(SecureProfile phone, string bus, string? mode, string? serial,
        CancellationToken ct, string? expectedHardwareId, string? expectedRevision)
    {
        var trust = Secure!;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, trust.Lifetime);
        deadline.CancelAfter(TimeSpan.FromSeconds(20));
        var token = deadline.Token;
        TlsTunnelBridge.ImportBridge? bridge = null;
        Task<int>? driver = null;
        try
        {
            if (_imports.Values.Any(b => b.Phone.Id == phone.Id && b.Bus == bus))
                return OperationResult.Fail("Already attached.");
            // TLS 1.3 can deliver a client-certificate rejection on first read.
            // A direct CLI attach must get a verified inventory before starting VHCI.
            if (expectedHardwareId == null || expectedRevision == null)
            {
                var listed = await ListSecureAsync(phone, token);
                var device = listed.SingleOrDefault(d => d.BusId == bus);
                if (device == null)
                    return OperationResult.Fail("No verified shared device at this bus ID.");
                expectedHardwareId = device.HardwareId;
                expectedRevision = device.Revision;
            }
            trust.Report(phone, SecureState.Connecting);
            using var leaf = trust.OpenIdentity(phone);
            var tls = await OpenChannel(phone, leaf, token);
            try
            {
                token.ThrowIfCancellationRequested();
                bridge = new(phone, bus, expectedHardwareId, expectedRevision, tls, trust.Lifetime);
            }
            catch
            {
                tls.Dispose();
                throw;
            }

            driver = AttachLoopbackAsync(bridge.Port.ToString(), bus, ResolveEffectiveReceiveMode(mode), serial, token);
            if (await Task.WhenAny(driver, bridge.Imported) == bridge.Imported)
                await bridge.Imported;
            bridge.DriverPort = await driver.WaitAsync(token);
            if (bridge.DriverPort <= 0) throw new IOException("Driver rejected attach.");
            await bridge.Imported.WaitAsync(token);
            var ports = await ReadDriverPortsAsync();
            if (ports.Count(d => MatchesEndpoint(d, bridge)) != 1)
            {
                // Never reclaim a rejected port based on a later snapshot. Its owner may change.
                driver = null;
                throw new IOException("Driver endpoint could not be verified.");
            }
            token.ThrowIfCancellationRequested();
            if (bridge.Completion.IsCompleted || !ReferenceEquals(trust.Phone, phone) ||
                !_imports.TryAdd(bridge.DriverPort, bridge))
                throw new IOException("Driver endpoint could not be verified.");

            trust.Report(phone, SecureState.Attached);
            _ = ObserveDisconnectAsync(bridge);
            bridge = null; // The disconnect observer now owns both sockets.
            return OperationResult.Ok();
        }
        catch (Exception ex)
        {
            deadline.Cancel();
            bridge?.Dispose();
            // An in-flight native attach can finish after cancellation. Close the tunnel
            // immediately and observe the eventual port without blocking revocation.
            if (bridge != null && driver != null)
                _ = ObserveDisconnectAsync(bridge, driver);
            ReportSecureFailure(phone, ex);
            return OperationResult.Fail(trust.State == SecureState.TrustFailed
                ? "Mutual TLS failed. Check both identities and approvals."
                : "Secure attach failed. Check the driver, Wi-Fi and Android sharing permission.");
        }
    }

    private async Task<int> AttachLoopbackAsync(string service, string bus, string mode, string? serial, CancellationToken ct)
    {
        const string host = "127.0.0.1";
        if (AllowNativeVhci)
        {
            int? port;
            if (DriverAdapter != null)
                port = await DriverAdapter.NativeAsync(host, service, bus, true, ct);
            else
            {
                var res = await Task.Run(() => VhciNativeClient.TryAttachDevice(host, bus, mode != "zero-copy",
                    once: true, serial: serial, servicePort: service), ct);
                port = res.InterfaceAvailable && !res.ShouldFallbackToCli ? res.Port : null;
            }
            if (port.HasValue) return port.Value;
        }
        ct.ThrowIfCancellationRequested();
        // --tcp-port is a global option. The attach subcommand's -t means --terse.
        var args = new List<string> { "--tcp-port", service, "attach", "--remote", host, "--bus-id", bus,
            "--once", "--terse", "--receive-mode", mode };
        if (!string.IsNullOrWhiteSpace(serial)) args.AddRange(["--serial", serial]);
        if (DriverAdapter != null) return await DriverAdapter.CliAsync(args, ct);
        var result = await RunCommandAsync(args, 12000, ct);
        return result.ExitCode == 0 && int.TryParse(result.Output.Trim(), out var number) ? number : 0;
    }

    private static bool MatchesEndpoint(ConnectedDevice d, TlsTunnelBridge.ImportBridge bridge) =>
        d.Port == bridge.DriverPort && d.ServerIP == "127.0.0.1" && d.ServicePort == bridge.Port && d.BusId == bridge.Bus;

    private async Task ObserveDisconnectAsync(TlsTunnelBridge.ImportBridge bridge, Task<int>? failedAttach = null)
    {
        bool released = false;
        try
        {
            await bridge.Completion.ConfigureAwait(false);
            if (failedAttach != null)
            {
                bridge.DriverPort = await failedAttach.ConfigureAwait(false);
                if (bridge.DriverPort <= 0 || _imports.ContainsKey(bridge.DriverPort)) return;
            }
            // A VHCI port can already have been assigned to a different device.
            // Never detach by a cached port alone.
            if ((await ReadDriverPortsAsync()).Count(d => MatchesEndpoint(d, bridge)) != 1)
                released = true;
            else if (DriverAdapter != null)
            {
                DriverAdapter.Detach(bridge.DriverPort);
                released = true;
            }
            else
            {
                var detach = VhciNativeClient.TryDetachPort(bridge.DriverPort);
                released = detach.InterfaceAvailable ? detach.Success :
                    (await RunCommandAsync(["detach", "-p", bridge.DriverPort.ToString()], 5000, default)).ExitCode == 0;
            }
        }
        catch (Exception e)
        {
            _logger.LogWarning("Secure disconnect cleanup failed ({Type}).", e.GetType().Name);
        }
        finally
        {
            _imports.TryRemove(new(bridge.DriverPort, bridge));
            bridge.Dispose();
            if (failedAttach == null && _imports.IsEmpty)
                Secure!.Report(bridge.Phone, released ? SecureState.Paired : SecureState.Failed);
            bridge.Released.TrySetResult(released);
        }
    }

    public async Task<List<ConnectedDevice>> GetConnectedDevicesAsync()
    {
        var devices = await ReadDriverPortsAsync();
        var phone = Secure?.Phone;
        if (phone == null) return devices;
        // A stale direct port or an unrelated loopback socket gives no
        // evidence of an attachment to this phone.
        var verified = new List<ConnectedDevice>();
        foreach (var device in devices)
        {
            if (!_imports.TryGetValue(device.Port, out var bridge) || !MatchesEndpoint(device, bridge) ||
                bridge.Completion.IsCompleted || !ReferenceEquals(phone, bridge.Phone)) continue;
            device.ServerIP = phone.Host;
            verified.Add(device);
        }
        return verified;
    }

    private Task<List<ConnectedDevice>> ReadDriverPortsAsync() =>
        DriverAdapter == null ? ReadSystemPortsAsync() : Task.FromResult(DriverAdapter.ReadPorts());

    public void Dispose()
    {
        foreach (var bridge in _imports.Values) bridge.Dispose();
        foreach (var bridge in _tlsBridges.Values) bridge.Dispose();
    }
}
