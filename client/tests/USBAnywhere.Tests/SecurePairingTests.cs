using Microsoft.Extensions.Logging.Abstractions;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using USBAnywhere.Models;
using USBAnywhere.Services;
using USBAnywhere.Services.Interfaces;
using Xunit;

namespace USBAnywhere.Tests;

public class SecurePairingTests
{
    private const string Host = "192.0.2.10";

    private sealed class Config(SecurePairing secure) : IConfigService
    {
        private AppConfig _settings = new();
        SecurePairing IConfigService.Secure => secure;
        bool IConfigService.AllowDiscovery => !secure.DisableDiscovery;
        public AppConfig Load() => _settings;
        public void Save(AppConfig value) => _settings = value;
        public void SetLanguage(string language) => _settings.Language = language;
    }

    private sealed class FakeDriver : UsbipService.IDriverAdapter, IDriverService, IDisposable
    {
        internal TcpClient? Client;
        internal bool Native;
        internal bool FakeSuccess;
        internal bool WrongRequest;
        internal int Port;
        internal string? Bus;
        internal int Detaches;
        internal TaskCompletionSource? FinishAttach;
        internal readonly TaskCompletionSource Imported = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource CleanupChecked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal (string Host, string Port, bool Once)? NativeArgs;
        internal IReadOnlyList<string>? CliArgs;
        internal bool Reused;
        public Task<bool> IsDriverInstalledAsync() => Task.FromResult(true);
        public Task<bool> InstallDriverAsync() => throw new NotSupportedException();
        public Task<bool> UninstallDriverAsync() => throw new NotSupportedException();
        public string GetDriverStatus() => "test";

        public async Task<int?> NativeAsync(string host, string service, string bus, bool once, CancellationToken ct)
        {
            NativeArgs = (host, service, once);
            return Native ? await ImportAsync(host, service, bus, ct) : null;
        }

        public Task<int> CliAsync(IReadOnlyList<string> args, CancellationToken ct)
        {
            CliArgs = args;
            return ImportAsync(args[4], args[1], args[6], ct);
        }

        private async Task<int> ImportAsync(string host, string service, string bus, CancellationToken ct)
        {
            if (host != "127.0.0.1") throw new InvalidOperationException("Non-loopback endpoint.");
            Bus = bus;
            Port = int.Parse(service);
            Client?.Dispose();
            Client = new TcpClient();
            await Client.ConnectAsync(host, Port, ct);
            var stream = Client.GetStream();
            var request = SecureUsbip.Import(WrongRequest ? "8-8" : bus);
            await stream.WriteAsync(request.AsMemory(0, 4), ct);
            await stream.WriteAsync(request.AsMemory(4), ct);
            await stream.ReadExactlyAsync(new byte[320], ct);
            Imported.TrySetResult();
            if (FinishAttach != null) await FinishAttach.Task;
            return 7;
        }

        public List<ConnectedDevice> ReadPorts()
        {
            if (FinishAttach?.Task.IsCompleted == true) CleanupChecked.TrySetResult();
            return Bus == null ? [] :
                [new() { Port = 7, BusId = Bus, ServerIP = "127.0.0.1", ServicePort = Reused || FakeSuccess ? Port + 1 : Port }];
        }

        public void Detach(int port)
        {
            Bus = null;
            Detaches++;
            Client?.Dispose();
        }

        public void Dispose() => Client?.Dispose();
    }

    private sealed class Rig : IAsyncDisposable
    {
        internal readonly TestIdentity Pc = new();
        internal readonly SecurePairingPeer Peer;
        internal readonly SecurePairing Trust;
        internal readonly Config Config;
        internal readonly FakeDriver Driver = new();
        internal readonly UsbipService Service;
        internal readonly FavoritesService Favorites;
        internal PairingSettings? Saved;
        internal bool MissingKey;

        internal Rig(bool expired = false, string role = SecureIdentity.ServerRole)
        {
            Peer = new(Pc.Pin, expired, role);
            Saved = new(new(Host, Peer.Identity.Pin, Pc.Pin, Guid.NewGuid()), [Host]);
            Trust = new(Saved, value => Saved = value, () =>
                MissingKey ? throw new AuthenticationException() : new X509Certificate2(Pc.Leaf));
            Config = new(Trust);
            Service = new(NullLogger<UsbipService>.Instance, new EnvironmentService(), Driver, configService: Config)
            {
                DriverAdapter = Driver,
                OpenChannel = (profile, cert, ct) =>
                    TlsTunnelBridge.AuthenticateAsync("127.0.0.1", Peer.Port, profile.ServerPin, cert, ct)
            };
            Favorites = new(Config, Service, (_, _) => throw new InvalidOperationException("Unexpected DNS probe."));
        }

        public async ValueTask DisposeAsync()
        {
            Service.Dispose();
            await Peer.DisposeAsync();
            Trust.Dispose();
            Pc.Dispose();
            Driver.Dispose();
        }
    }

    [Fact]
    public async Task UserKey_ReopensNonExportableAndWorksWithSchannel()
    {
        var name = "USBAnywhere.Test." + Guid.NewGuid();
        var path = @"Software\" + name;
        try
        {
            using var settings = Microsoft.Win32.Registry.CurrentUser.CreateSubKey(path);
            string pin;
            using (var first = SecureIdentity.OpenKey(settings, name, true, false))
                pin = SecureIdentity.Fingerprint(first);
            using var reopened = SecureIdentity.OpenKey(settings, name, false, false);
            Assert.Equal(pin, SecureIdentity.Fingerprint(reopened));
            using var key = System.Security.Cryptography.CngKey.Open(name);
            Assert.Equal(System.Security.Cryptography.CngExportPolicies.None, key.ExportPolicy);
            await using var peer = new SecurePairingPeer(pin);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var tls = await TlsTunnelBridge.AuthenticateAsync("127.0.0.1", peer.Port, peer.Identity.Pin, reopened, timeout.Token);
            Assert.Single(await SecureUsbip.ListAsync(tls, Host, timeout.Token));
            Assert.Equal(pin, peer.VerifiedClient);
            using var rotated = SecureIdentity.OpenKey(settings, name, true, true);
            Assert.NotEqual(pin, SecureIdentity.Fingerprint(rotated));
        }
        finally
        {
            if (System.Security.Cryptography.CngKey.Exists(name))
            {
                using var key = System.Security.Cryptography.CngKey.Open(name);
                key.Delete();
            }
            Microsoft.Win32.Registry.CurrentUser.DeleteSubKey(path, throwOnMissingSubKey: false);
        }
    }

    [Fact]
    public void MissingOrInterruptedTrustNeverFallsBackToLegacy()
    {
        foreach (var settings in new PairingSettings?[] { null, new(null, [Host], Locked: true) })
        {
            using var trust = new SecurePairing(settings, _ => { }, () => throw new InvalidOperationException());
            Assert.True(trust.DisableDiscovery);
            Assert.True(trust.ForbidLegacy(Host));
            Assert.Equal(SecureState.TrustFailed, trust.State);
        }
    }

    [Fact]
    public void Fingerprint_AcceptsOnlyFullHexWithDisplaySeparators()
    {
        using var cert = new TestIdentity();
        var display = string.Join(": ", cert.Pin.ToUpperInvariant().Chunk(2).Select(chars => new string(chars)));
        Assert.Equal(cert.Pin, SecureIdentity.Normalize(display));
        foreach (var bad in new[] { "UA2:123456", cert.Pin[..62], cert.Pin + "00", cert.Pin + "\t", "z" + cert.Pin[1..] })
            Assert.Throws<FormatException>(() => SecureIdentity.Normalize(bad));
        Assert.False(SecureIdentity.Matches(cert.Leaf, cert.Pin, SecureIdentity.ServerRole));
        Assert.False(SecureIdentity.Matches(null, cert.Pin, SecureIdentity.ClientRole));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ListImportAndTransfer_UseFreshMutualTlsAndOneExclusiveDriverEndpoint(bool native)
    {
        await using var rig = new Rig();
        rig.Driver.Native = native;
        Assert.Equal(SecureState.Paired, rig.Trust.State);
        var device = Assert.Single(await rig.Service.ListDevicesAsync(Host));
        Assert.Equal("1234:abcd", device.HardwareId);
        Assert.Equal("1-2", device.BusId);
        Assert.Equal(SecureState.Verified, rig.Trust.State);
        Assert.Equal(SslProtocols.Tls13, rig.Peer.Negotiated);
        Assert.Equal(rig.Pc.Pin, rig.Peer.VerifiedClient);
        var result = await rig.Service.ConnectAsync(Host, device.BusId, attachOnce: false);
        Assert.True(result.Success, result.Error);
        Assert.Equal(2, rig.Peer.Connections.Count);
        Assert.Equal(new byte[] { 1, 17, 128, 5, 0, 0, 0, 0 }, rig.Peer.Requests.First());
        Assert.Equal(SecureUsbip.Import("1-2"), rig.Peer.Requests.Last());
        Assert.Equal(SecureState.Attached, rig.Trust.State);
        Assert.Equal(("127.0.0.1", rig.Driver.Port.ToString(), true), rig.Driver.NativeArgs);
        Assert.InRange(rig.Driver.Port, 1024, 65535);
        Assert.DoesNotContain(rig.Driver.Port, new[] { 3240, 3241, 3243 });
        if (native) Assert.Null(rig.Driver.CliArgs);
        else Assert.Equal(["--tcp-port", rig.Driver.Port.ToString(), "attach", "--remote", "127.0.0.1",
            "--bus-id", "1-2", "--once", "--terse", "--receive-mode", "low-latency"], rig.Driver.CliArgs);
        Assert.Equal(Host, Assert.Single(await rig.Service.GetConnectedDevicesAsync()).ServerIP);
        Assert.False(await rig.Service.AttachDeviceAsync(Host, device.BusId));
        using var extra = new TcpClient();
        await Assert.ThrowsAsync<SocketException>(() => extra.ConnectAsync(IPAddress.Loopback, rig.Driver.Port));
        var stream = rig.Driver.Client!.GetStream();
        await stream.WriteAsync("test"u8.ToArray());
        var echo = new byte[4];
        await stream.ReadExactlyAsync(echo).AsTask().WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal("test"u8.ToArray(), echo);
        Assert.True(await rig.Service.DetachDeviceAsync("7"));
        Assert.Null(rig.Driver.Bus);
        Assert.Equal(2, rig.Peer.Requests.Count);
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("wrong-role")]
    [InlineData("missing-client-request")]
    [InlineData("unknown-pc")]
    [InlineData("server-pin")]
    [InlineData("missing-key")]
    [InlineData("plaintext")]
    [InlineData("tls12")]
    public async Task Failure_NeverReachesUsbOrLegacy(string problem)
    {
        await using var rig = new Rig(problem == "expired",
            problem == "wrong-role" ? SecureIdentity.ClientRole : SecureIdentity.ServerRole);
        if (problem == "missing-client-request") rig.Peer.RequestClient = false;
        if (problem == "unknown-pc") rig.Peer.Approved = new string('0', 64);
        if (problem == "missing-key") rig.MissingKey = true;
        if (problem == "plaintext") rig.Peer.Plaintext = true;
        if (problem == "tls12") rig.Peer.Protocol = SslProtocols.Tls12;
        if (problem == "server-pin") rig.Trust.Change(rig.Trust.Phone! with { ServerPin = new string('0', 64) });
        Assert.Empty(await rig.Service.ListDevicesAsync(Host));
        Assert.False(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        Assert.Null(rig.Driver.NativeArgs);
        Assert.Empty(rig.Peer.Requests);
        Assert.True(rig.Service.ForbidLegacy(Host));
        Assert.Throws<InvalidOperationException>(() => rig.Service.ResolveAttachEndpoint(Host));
        if (problem is "expired" or "server-pin" or "missing-key" or "wrong-role" or "unknown-pc")
        {
            Assert.Equal(SecureState.TrustFailed, rig.Trust.State);
            Assert.True(rig.Peer.Connections.Count <= 1);
        }
    }

    [Fact]
    public async Task PhoneRejectsAbsentClientCertificateBeforeUsb()
    {
        await using var rig = new Rig();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, rig.Peer.Port, timeout.Token);
        using var tls = new System.Net.Security.SslStream(tcp.GetStream());
        var problem = await Record.ExceptionAsync(async () =>
        {
            await tls.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions
            {
                TargetHost = "127.0.0.1",
                AllowTlsResume = false,
                EnabledSslProtocols = SslProtocols.Tls13,
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                    SecureIdentity.Matches(cert as X509Certificate2, rig.Peer.Identity.Pin, SecureIdentity.ServerRole)
            }, timeout.Token);
            await SecureUsbip.ListAsync(tls, Host, timeout.Token);
        });
        Assert.True(problem is AuthenticationException or IOException or SocketException);
        Assert.Null(rig.Peer.VerifiedClient);
        Assert.Empty(rig.Peer.Requests);
    }

    [Fact]
    public async Task LegacyPairDiscoveryAndPersistenceAreBlockedEvenWithOldSettings()
    {
        await using var rig = new Rig();
        rig.Config.Load().PairedServers.Add(new() { Host = Host, UseTls = false });
        using var trap = new TcpListener(IPAddress.Loopback, 0);
        trap.Start();
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        Assert.False((await new PairingClientService(rig.Config).PairWithServerAsync(
            "127.0.0.1", "123456", ((IPEndPoint)trap.LocalEndpoint).Port, deadline.Token)).Success);
        Assert.False(trap.Pending());
        Assert.Empty(await new NetworkScanner(rig.Config).ScanNetworkAsync("192.0.2.0/30"));
        Assert.False(await new VpnService(rig.Config).TestUSBIPOnPeerAsync(Host));
        Assert.False((await rig.Service.SetKernelPersistentDevicesAsync(
            [new(Host, "3240", "1-2", "", "low-latency", false)])).Success);
        await rig.Service.NotifyRemoteUnbindBestEffortAsync([(Host, "1-2")]);
        Assert.Empty(rig.Peer.Connections);
    }

    [Fact]
    public async Task ForgetClosesTransferAndRejectsStaleRoutesAfterRestart()
    {
        await using var rig = new Rig();
        Assert.True(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        var old = rig.Trust.Phone!;
        var lifetime = rig.Trust.Lifetime;
        await rig.Service.ChangeTrustAsync(null);
        Assert.True(lifetime.IsCancellationRequested);
        await EventuallyAsync(() => rig.Driver.Detaches > 0);
        Assert.False(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        Assert.Empty(await rig.Service.ListDevicesAsync(Host));
        rig.Trust.Report(old, SecureState.Attached);
        Assert.Equal(SecureState.Unpaired, rig.Trust.State);
        using var restarted = new SecurePairing(rig.Saved, _ => { }, () => throw new InvalidOperationException());
        Assert.True(restarted.ForbidLegacy(Host));
        Assert.True(restarted.ForbidLegacy("::ffff:" + Host));
        Assert.Null(restarted.Phone);
        Assert.Equal(2, rig.Peer.Connections.Count);
    }

    [Fact]
    public async Task DriverEndpointAndImportMustMatchAndReusedPortIsNeverDetached()
    {
        await using var rig = new Rig();
        rig.Driver.WrongRequest = true;
        Assert.False(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        Assert.Equal(5, Assert.Single(rig.Peer.Requests)[3]);
        rig.Driver.WrongRequest = false;
        rig.Peer.WrongDevice = true;
        Assert.False(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        rig.Peer.WrongDevice = false;
        rig.Driver.FakeSuccess = true;
        Assert.False(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        rig.Driver.FakeSuccess = false;
        Assert.True(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        rig.Driver.Reused = true;
        rig.Peer.Connections.Last().Dispose();
        await EventuallyAsync(() => rig.Trust.State == SecureState.Paired);
        Assert.Equal(0, rig.Driver.Detaches);
        Assert.Empty(await rig.Service.GetConnectedDevicesAsync());
    }

    [Fact]
    public async Task SecureFavoriteRequiresMatchingRevision()
    {
        await using var rig = new Rig();
        Assert.False(rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd").Success);
        Assert.True(rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd", revision: "0100").Success);
        var favorite = Assert.Single(rig.Favorites.GetFavorites());
        foreach (var revision in new string?[] { null, "", "0101" })
        {
            favorite.Revision = revision;
            Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        }
        Assert.Null(rig.Driver.Client);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChangedRevisionBetweenListAndImportBlocksDriver(bool automatic)
    {
        await using var rig = new Rig();
        rig.Peer.ImportRevision = 0x0101;
        if (automatic)
        {
            rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd", revision: "0100");
            var favorite = Assert.Single(rig.Favorites.GetFavorites());
            Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        }
        else
        {
            Assert.Single(await rig.Service.ListDevicesAsync(Host));
            Assert.False(await rig.Service.AttachDeviceAsync(Host, "1-2"));
        }
        Assert.Equal(2, rig.Peer.Requests.Count);
        Assert.Empty(await rig.Service.GetConnectedDevicesAsync());
        Assert.NotEqual(SecureState.Attached, rig.Trust.State);
    }

    [Fact]
    public async Task ReconnectRequiresOptInActiveSessionUniqueMatchAndSameApproval()
    {
        await using var rig = new Rig();
        rig.Favorites.AddFavorite(Host, "1-2", "USB", false, "low-latency", "1234:abcd", "legacy.example", revision: "0100");
        var favorite = Assert.Single(rig.Favorites.GetFavorites());
        Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        favorite.AutoConnect = true;
        favorite.AttachMode = "always";
        Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, false, default)).Success);
        Assert.Empty(rig.Peer.Connections);
        rig.Peer.Buses = ["1-2", "1-3"];
        Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        Assert.Null(rig.Driver.Client);
        rig.Peer.Buses = ["1-2"];
        Assert.True((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        rig.Peer.Connections.Last().Dispose();
        await EventuallyAsync(() => rig.Trust.State == SecureState.Paired);
        rig.Peer.Buses = [];
        Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        rig.Peer.Buses = ["2-9"];
        var moved = rig.Trust.Phone! with { Host = "192.0.2.11" };
        await rig.Service.ChangeTrustAsync(moved);
        Assert.True((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        Assert.Equal(moved.Host, favorite.ServerIP);
        Assert.Equal("2-9", favorite.BusId);
        Assert.Equal("2-9", rig.Driver.Bus);
        await rig.Service.ChangeTrustAsync(moved with { Id = Guid.NewGuid() });
        Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        await rig.Service.ChangeTrustAsync(null);
        Assert.False((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
        Assert.True(rig.Service.ForbidLegacy(Host));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RevocationCleansUpOnlyTheMatchingLateDriverPort(bool reused)
    {
        await using var rig = new Rig();
        rig.Driver.Native = true;
        rig.Driver.FinishAttach = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var pending = rig.Service.AttachDeviceAsync(Host, "1-2");
        try
        {
            await rig.Driver.Imported.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await rig.Service.ChangeTrustAsync(null).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(await pending);
            Assert.Equal(0, rig.Driver.Detaches);
            rig.Driver.Reused = reused;
        }
        finally { rig.Driver.FinishAttach.TrySetResult(); }
        await rig.Driver.CleanupChecked.Task.WaitAsync(TimeSpan.FromSeconds(5));
        if (!reused) await EventuallyAsync(() => rig.Driver.Detaches == 1);
        Assert.Equal(reused ? 0 : 1, rig.Driver.Detaches);
        Assert.Equal(reused ? "1-2" : null, rig.Driver.Bus);
        Assert.Equal(SecureState.Unpaired, rig.Trust.State);
    }

    [Fact]
    public async Task SuspendAndRepeatedReattachUseFreshAuthenticatedBridges()
    {
        await using var rig = new Rig();
        rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd", revision: "0100");
        var favorite = Assert.Single(rig.Favorites.GetFavorites());
        for (int cycle = 1; cycle <= 3; cycle++)
        {
            Assert.True((await rig.Favorites.ReconnectSecureAsync(favorite, true, default)).Success);
            Assert.Equal(2 * cycle, rig.Peer.Connections.Count);
            Assert.Empty(rig.Service.DetachAllConnectedDevicesFastForSuspend());
            await EventuallyAsync(() => rig.Trust.State == SecureState.Paired);
            Assert.Equal(cycle, rig.Driver.Detaches);
            Assert.Empty(await rig.Service.GetConnectedDevicesAsync());
        }
    }

    [Fact]
    public async Task RevocationCancelsHandshake()
    {
        await using var rig = new Rig();
        rig.Peer.Stall = true;
        var pending = rig.Service.ListDevicesAsync(Host);
        await EventuallyAsync(() => !rig.Peer.Connections.IsEmpty);
        await rig.Service.ChangeTrustAsync(null);
        Assert.Empty(await pending.WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(SecureState.Unpaired, rig.Trust.State);
    }

    [Fact]
    public async Task MonitorNeverRevivesManualOrRevokedFavorite()
    {
        await using var rig = new Rig();
        using var monitor = new ConnectionMonitorService(rig.Service, rig.Favorites);
        monitor.AddDevice(Host, "1-2");
        Assert.Null(monitor.GetMonitoredDevice(Host, "1-2"));
        rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd", revision: "0100");
        rig.Config.Load().EnforceSessionIsolation = false;
        monitor.AddDevice(Host, "1-2", initiallyConnected: false);
        var target = Assert.IsType<MonitoredDevice>(monitor.GetMonitoredDevice(Host, "1-2"));
        monitor.Start();
        await monitor.TryReconnect(target);
        Assert.Equal(SecureState.Attached, rig.Trust.State);
        await rig.Service.ChangeTrustAsync(null);
        await monitor.TryReconnect(target);
        Assert.Null(monitor.GetMonitoredDevice(Host, "1-2"));
        Assert.Equal(2, rig.Peer.Requests.Count);
    }

    [Fact]
    public async Task RemoteRevocationDuringUseStopsRetriesUntilReapproval()
    {
        await using var rig = new Rig();
        rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd", revision: "0100");
        var fav = Assert.Single(rig.Favorites.GetFavorites());
        Assert.True((await rig.Favorites.ReconnectSecureAsync(fav, true, default)).Success);
        rig.Peer.Approved = new string('0', 64);
        rig.Peer.Connections.Last().Dispose();
        await EventuallyAsync(() => rig.Trust.State == SecureState.Paired);
        Assert.False((await rig.Favorites.ReconnectSecureAsync(fav, true, default)).Success);
        Assert.Equal(SecureState.TrustFailed, rig.Trust.State);
        rig.Peer.Approved = rig.Pc.Pin;
        Assert.False((await rig.Favorites.ReconnectSecureAsync(fav, true, default)).Success);
        Assert.Equal(3, rig.Peer.Connections.Count);
        await rig.Service.ChangeTrustAsync(rig.Trust.Phone! with { });
        Assert.True((await rig.Favorites.ReconnectSecureAsync(fav, true, default)).Success);
    }

    [Fact]
    public async Task ActiveIdentityChangeCancelsTransferAndRejectsOldFavorites()
    {
        await using var rig = new Rig();
        rig.Favorites.AddFavorite(Host, "1-2", "USB", true, "low-latency", "1234:abcd", revision: "0100");
        var fav = Assert.Single(rig.Favorites.GetFavorites());
        Assert.True((await rig.Favorites.ReconnectSecureAsync(fav, true, default)).Success);
        Assert.NotNull(rig.Service.GetCachedHardwareId(Host, "1-2"));
        await rig.Service.ChangeTrustAsync(rig.Trust.Phone! with { Id = Guid.NewGuid(), ServerPin = new string('0', 64) });
        Assert.Null(rig.Service.GetCachedHardwareId(Host, "1-2"));
        Assert.False((await rig.Favorites.ReconnectSecureAsync(fav, true, default)).Success);
        Assert.Empty(await rig.Service.GetConnectedDevicesAsync());
        Assert.Equal(1, rig.Driver.Detaches);
        Assert.Empty(await rig.Service.ListDevicesAsync(Host));
        Assert.Equal(SecureState.TrustFailed, rig.Trust.State);
    }

    [Fact]
    public async Task DeviceListRejectsOversizeOrMalformedResponses()
    {
        foreach (var header in new byte[][]
        {
            [1, 16, 0, 5, 0, 0, 0, 0],
            [1, 17, 0, 3, 0, 0, 0, 0],
            [1, 17, 0, 5, 0, 0, 0, 0, 255, 255, 255, 255]
        })
        {
            using var stream = new MemoryStream([.. new byte[8], .. header]);
            await Assert.ThrowsAsync<InvalidDataException>(() => SecureUsbip.ListAsync(stream, Host, default));
        }
    }

    private static async Task EventuallyAsync(Func<bool> predicate)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        while (!predicate()) await Task.Delay(20, deadline.Token);
    }
}
