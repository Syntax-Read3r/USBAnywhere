using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using USBAnywhere.Services;

namespace USBAnywhere.Tests;

// Schannel needs named keys. No roots, certificates or trust are installed.
internal sealed class TestIdentity : IDisposable
{
    private readonly CngKey _key;

    internal X509Certificate2 Leaf { get; }
    internal string Pin => SecureIdentity.Fingerprint(Leaf);

    internal TestIdentity(string role = SecureIdentity.ClientRole, bool expired = false, string? runId = null)
    {
        _key = CngKey.Create(CngAlgorithm.ECDsaP256, "USBAnywhere.Test." + (runId ?? Guid.NewGuid().ToString()),
            new CngKeyCreationParameters { ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing });
        try
        {
            using var signer = new ECDsaCng(_key);
            Leaf = SecureIdentity.Issue(signer, role, DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(expired ? -1 : 1));
        }
        catch
        {
            _key.Delete();
            _key.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        Leaf.Dispose();
        _key.Delete();
        _key.Dispose();
    }
}

internal sealed class SecurePairingPeer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(60));
    private readonly ConcurrentBag<Task> _clients = new();
    private readonly Task _server;
    internal TestIdentity Identity { get; }
    internal string Approved { get; set; }
    internal int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    internal bool RequestClient { get; set; } = true;
    internal bool Plaintext { get; set; }
    internal bool Stall { get; set; }
    internal bool WrongDevice { get; set; }
    internal ushort ImportRevision { get; set; } = 0x0100;
    internal bool SimulateControlTransfer { get; set; }
    internal SslProtocols Protocol { get; set; } = SslProtocols.Tls13;
    internal SslProtocols Negotiated { get; private set; }
    internal string? VerifiedClient { get; private set; }
    internal string[] Buses { get; set; } = ["1-2"];
    internal ConcurrentQueue<byte[]> Requests { get; } = new();
    internal ConcurrentQueue<TcpClient> Connections { get; } = new();

    internal SecurePairingPeer(string pin, bool expired = false, string role = SecureIdentity.ServerRole)
    {
        Identity = new TestIdentity(role, expired);
        Approved = pin;
        _listener.Start();
        _server = ListenAsync(_stop.Token);
    }

    private async Task ListenAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(token);
                Connections.Enqueue(client);
                _clients.Add(ServeAsync(client, token));
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    private static byte[] Descriptor(string bus, ushort revision = 0x0100)
    {
        var d = new byte[312];
        Encoding.ASCII.GetBytes(bus, d.AsSpan(256));
        BinaryPrimitives.WriteUInt16BigEndian(d.AsSpan(300), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(d.AsSpan(302), 0xabcd);
        BinaryPrimitives.WriteUInt16BigEndian(d.AsSpan(304), revision);
        d[311] = 1;
        return d;
    }

    private async Task ServeAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        try
        {
            var stream = client.GetStream();
            if (Stall) { await Task.Delay(Timeout.Infinite, ct); return; }
            if (Plaintext) { await stream.WriteAsync("not TLS"u8.ToArray(), ct); return; }
            using var tls = new SslStream(stream);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = Identity.Leaf,
                ClientCertificateRequired = RequestClient,
                AllowTlsResume = false,
                EnabledSslProtocols = Protocol,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    SecureIdentity.Matches(certificate as X509Certificate2, Approved, SecureIdentity.ClientRole)
            }, ct);
            Negotiated = tls.SslProtocol;
            if (tls.IsMutuallyAuthenticated && tls.RemoteCertificate is X509Certificate2 pc)
                VerifiedClient = SecureIdentity.Fingerprint(pc);
            var header = new byte[8];
            await tls.ReadExactlyAsync(header, ct);
            if (header[3] == 5)
            {
                Requests.Enqueue(header);
                var buses = Buses;
                byte[] response = [1, 17, 0, 5, 0, 0, 0, 0, 0, 0, 0, (byte)buses.Length];
                await tls.WriteAsync(response.AsMemory(0, 3), ct);
                await tls.WriteAsync(response.AsMemory(3), ct);
                foreach (var bus in buses)
                {
                    var bytes = Descriptor(bus);
                    await tls.WriteAsync(bytes.AsMemory(0, 149), ct);
                    await tls.WriteAsync(bytes.AsMemory(149), ct);
                    await tls.WriteAsync(new byte[4], ct);
                }
                return;
            }
            var id = new byte[32];
            await tls.ReadExactlyAsync(id, ct);
            Requests.Enqueue([.. header, .. id]);
            var requested = Encoding.ASCII.GetString(id).TrimEnd('\0');
            if (!Buses.Contains(requested)) return;
            await tls.WriteAsync(new byte[] { 1, 17, 0, 3, 0, 0, 0, 0 }, ct);
            await tls.WriteAsync(Descriptor(WrongDevice ? "5-5" : requested, ImportRevision), ct);
            if (SimulateControlTransfer)
            {
                var submit = new byte[48];
                await tls.ReadExactlyAsync(submit, ct);
                if (BinaryPrimitives.ReadInt32BigEndian(submit) != 1 ||
                    !submit.AsSpan(40).SequenceEqual(new byte[] { 0x80, 8, 0, 0, 0, 0, 1, 0 })) return;
                var reply = new byte[49];
                reply[3] = 3;
                submit.AsSpan(4, 4).CopyTo(reply.AsSpan(4));
                reply[15] = reply[27] = reply[48] = 1;
                await tls.WriteAsync(reply, ct);
                return;
            }
            var buffer = new byte[256];
            int read;
            while ((read = await tls.ReadAsync(buffer, ct)) > 0)
                await tls.WriteAsync(buffer.AsMemory(0, read), ct);
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or SocketException or
            OperationCanceledException or ObjectDisposedException) { }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await _server;
        _listener.Stop();
        await Task.WhenAll(_clients);
        _stop.Dispose();
        Identity.Dispose();
    }
}
