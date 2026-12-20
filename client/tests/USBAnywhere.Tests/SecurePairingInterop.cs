using System.Buffers.Binary;
using System.IO;
using System.Net;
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
            await using var peer = new SecurePairingPeer(pc.Pin) { SimulateControlTransfer = true };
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
            Assert.Equal("0100", device.Revision);
            var phone = new SecureProfile("127.0.0.1", pin, pc.Pin, Guid.NewGuid());
            using var bridge = new TlsTunnelBridge.ImportBridge(phone, device.BusId, device.HardwareId,
                device.Revision, import, ct);
            using (var driver = new TcpClient())
            {
                await driver.ConnectAsync(IPAddress.Loopback, bridge.Port, ct);
                using var stream = driver.GetStream();
                await stream.WriteAsync(SecureUsbip.Import(device.BusId), ct);
                await bridge.Imported.WaitAsync(ct);
                var reply = new byte[320];
                await stream.ReadExactlyAsync(reply, ct);
                Assert.Equal(new byte[] { 1, 17, 0, 3, 0, 0, 0, 0 }, reply[..8]);
                await VerifyControlTransferAsync(stream, ct);
            }
            await bridge.Completion.WaitAsync(ct);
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

    private static async Task VerifyControlTransferAsync(Stream stream, CancellationToken ct)
    {
        // CMD_SUBMIT, bus 1 device 2, control IN, one byte. USB setup uses little-endian wLength.
        const int sequence = 0x01020304;
        int[] fields = [1, sequence, 0x00010002, 1, 0, 0, 1, 0, 0, 0];
        var submit = new byte[48];
        for (int i = 0; i < fields.Length; i++)
            BinaryPrimitives.WriteInt32BigEndian(submit.AsSpan(i * 4), fields[i]);
        new byte[] { 0x80, 8, 0, 0, 0, 0, 1, 0 }.CopyTo(submit, 40); // GET_CONFIGURATION
        await stream.WriteAsync(submit, ct);

        var header = new byte[48];
        await stream.ReadExactlyAsync(header, ct);
        Assert.Equal(3, BinaryPrimitives.ReadInt32BigEndian(header)); // RET_SUBMIT
        Assert.Equal(sequence, BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(4)));
        Assert.Equal(0, BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(20))); // status
        Assert.Equal(1, BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(24))); // actual length
        Assert.Equal(0, BinaryPrimitives.ReadInt32BigEndian(header.AsSpan(36))); // error count
        var data = new byte[1];
        await stream.ReadExactlyAsync(data, ct);
        Assert.Equal(1, data[0]); // Synthetic device's active configuration.
    }
}
