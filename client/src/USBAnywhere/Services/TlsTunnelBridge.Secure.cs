using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace USBAnywhere.Services;

public sealed partial class TlsTunnelBridge
{
    internal const int SecurePort = 3243;

    internal static async Task<SslStream> AuthenticateAsync(string host, int port, string serverPin,
        X509Certificate2 identity, CancellationToken ct)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        SslStream? tls = null;
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 3);
            await socket.ConnectAsync(host, port, ct);
            tls = new SslStream(new NetworkStream(socket, ownsSocket: true));
            await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls13,
                AllowTlsResume = false,
                AllowRenegotiation = false,
                ClientCertificates = new X509CertificateCollection { identity },
                LocalCertificateSelectionCallback = (_, _, _, _, _) => identity,
                CertificateChainPolicy = new X509ChainPolicy
                {
                    DisableCertificateDownloads = true,
                    RevocationMode = X509RevocationMode.NoCheck
                },
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                    SecureIdentity.Matches(cert as X509Certificate2, serverPin, SecureIdentity.ServerRole)
            }, ct).ConfigureAwait(false);
            if (tls.SslProtocol != SslProtocols.Tls13 || !tls.IsMutuallyAuthenticated ||
                !identity.Equals(tls.LocalCertificate))
                throw new AuthenticationException("Mutual TLS 1.3 required.");
            return tls;
        }
        catch
        {
            tls?.Dispose();
            socket.Dispose();
            throw;
        }
    }

    // No listener cache for secure phones. One driver, one exact IMPORT and
    // one authenticated channel per attempt, owned by the current trust revision.
    internal sealed class ImportBridge : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        private readonly CancellationTokenSource _stop;
        private readonly TaskCompletionSource _imported = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task Imported => _imported.Task;
        internal TaskCompletionSource<bool> Released { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal Task Completion { get; }
        internal int Port { get; }
        internal string Bus { get; }
        internal SecureProfile Phone { get; }
        internal int DriverPort { get; set; }

        internal ImportBridge(SecureProfile phone, string bus, string hardwareId, string revision, SslStream tls, CancellationToken lifetime)
        {
            Phone = phone;
            Bus = bus;
            var request = SecureUsbip.Import(bus);
            _listener.Start(1);
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _stop = CancellationTokenSource.CreateLinkedTokenSource(lifetime);
            Completion = PumpAsync(request, hardwareId, revision, tls, _stop.Token);
        }

        private async Task PumpAsync(byte[] request, string hardwareId, string revision, SslStream tls, CancellationToken ct)
        {
            using (tls)
            using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                try
                {
                    handshake.CancelAfter(TimeSpan.FromSeconds(12));
                    var token = handshake.Token;
                    using var driver = await _listener.AcceptTcpClientAsync(token).ConfigureAwait(false);
                    _listener.Stop();
                    driver.NoDelay = true;
                    using var local = driver.GetStream();
                    var received = new byte[request.Length];
                    await local.ReadExactlyAsync(received, token).ConfigureAwait(false);
                    if (!received.AsSpan().SequenceEqual(request))
                        throw new InvalidDataException("Unexpected loopback USB/IP request.");
                    var reply = await SecureUsbip.ImportAsync(tls, Bus, hardwareId, revision, token).ConfigureAwait(false);
                    await local.WriteAsync(reply, token).ConfigureAwait(false);
                    _imported.TrySetResult();

                    using var pump = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    var up = local.CopyToAsync(tls, 65536, pump.Token);
                    var down = tls.CopyToAsync(local, 65536, pump.Token);
                    await Task.WhenAny(up, down).ConfigureAwait(false);
                    pump.Cancel();
                    try { await Task.WhenAll(up, down).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (pump.IsCancellationRequested) { }
                }
                catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or
                    AuthenticationException or ObjectDisposedException or InvalidDataException)
                {
                    _imported.TrySetException(e);
                }
                finally
                {
                    _listener.Stop();
                    _imported.TrySetCanceled();
                }
            }
        }

        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            _stop.Cancel();
            _listener.Stop();
            _stop.Dispose();
        }
    }
}
