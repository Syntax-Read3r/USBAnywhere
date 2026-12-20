using System.IO;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using USBAnywhere.Services;
using Xunit;

namespace USBAnywhere.Tests;

public class SecurePairingInterop
{
    [Fact]
    public async Task VerifyPeer()
    {
        // In normal CI, exercise the same probe against the independent loopback double.
        var dir = Environment.GetEnvironmentVariable("USBANYWHERE_TEST_PEER_DIR");
        var runId = dir == null ? Guid.NewGuid().ToString("N") : Path.GetFileName(dir);
        using var pc = new TestIdentity(runId: runId + ".pc");
        using var unknown = new TestIdentity(runId: runId + ".unknown");
        if (dir == null)
        {
            await using var peer = new SecurePairingPeer(pc.Pin);
            await ProbeAsync(peer.Port, peer.Identity.Pin, pc, unknown);
            Assert.Equal(3, peer.Requests.Count);
            return;
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
        var clientFile = Path.Combine(dir, "client.sha256");
        await File.WriteAllTextAsync(clientFile + ".tmp", pc.Pin, new UTF8Encoding(false), timeout.Token);
        File.Move(clientFile + ".tmp", clientFile);
        var ready = Path.Combine(dir, "ready.json");
        while (!File.Exists(ready)) await Task.Delay(100, timeout.Token);
        if (new FileInfo(ready).Length > 1024) throw new InvalidDataException("Oversized peer description.");
        using var info = JsonDocument.Parse(await File.ReadAllBytesAsync(ready, timeout.Token));
        var port = info.RootElement.GetProperty("port").GetInt32();
        var pin = info.RootElement.GetProperty("serverSha256").GetString();
        if (port is < 1024 or > 65535 or 3240 or 3241 || pin != SecureIdentity.Normalize(pin))
            throw new InvalidDataException("Invalid peer description.");
        await ProbeAsync(port, pin!, pc, unknown);
        File.WriteAllText(Path.Combine(dir, "verified"), "");
    }

    private static async Task ProbeAsync(int port, string pin, TestIdentity pc, TestIdentity unknown)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = deadline.Token;
        Task<SslStream> Open(string expected, TestIdentity identity) =>
            TlsTunnelBridge.AuthenticateAsync("127.0.0.1", port, expected, identity.Leaf, ct);

        using (var list = await Open(pin, pc))
        {
            Assert.True(list.IsMutuallyAuthenticated);
            Assert.Equal(SslProtocols.Tls13, list.SslProtocol);
            var device = Assert.Single(await SecureUsbip.ListAsync(list, "127.0.0.1", ct));
            Assert.Equal("1-2", device.BusId);
            using var import = await Open(pin, pc);
            Assert.True(import.IsMutuallyAuthenticated);
            Assert.Equal(SslProtocols.Tls13, import.SslProtocol);
            var reply = await SecureUsbip.ImportAsync(import, device.BusId, device.HardwareId, ct);
            Assert.Equal(320, reply.Length);
        }

        // The JVM may reject a TLS 1.3 client on the first read after handshake.
        var rejected = await Record.ExceptionAsync(async () =>
        {
            using var tls = await Open(pin, unknown);
            await SecureUsbip.ListAsync(tls, "127.0.0.1", ct);
        });
        Assert.True(rejected is AuthenticationException or SocketException,
            "Expected an unapproved PC to be rejected.");
        await Assert.ThrowsAnyAsync<AuthenticationException>(async () =>
        {
            using var tls = await Open(new string('0', 64), pc);
        });
        // A crashed or unreachable server must not count as two successful denials.
        using var final = await Open(pin, pc);
        Assert.Equal("1-2", Assert.Single(await SecureUsbip.ListAsync(final, "127.0.0.1", ct)).BusId);
    }
}
