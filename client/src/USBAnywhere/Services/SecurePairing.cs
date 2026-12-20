using Microsoft.Win32;
using System.Net;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using USBAnywhere.Models;

namespace USBAnywhere.Services;

internal enum SecureState { Unpaired, Paired, Connecting, Verified, Attached, Failed, TrustFailed }

internal sealed record SecureProfile(string Host, string ServerPin, string ClientPin, Guid Id);
internal sealed record PairingSettings(SecureProfile? Phone, string[] Reserved, bool Locked = false);

// Public trust metadata is per Windows user, separate from portable settings and
// legacy PAIR responses. A stale config.json write cannot undo a revocation.
internal sealed class SecurePairing : IDisposable
{
    private readonly Action<PairingSettings> _save;
    private readonly Func<X509Certificate2> _identity;
    private readonly object _sync = new();
    private CancellationTokenSource _lifetime = new();
    private PairingSettings _settings;
    private bool _blocked;
    private SecureState _state;
    internal event Action<SecureState>? Changed;

    internal SecurePairing(bool savedSecureFavorite) : this(Read(savedSecureFavorite), Write, () => SecureIdentity.Open(false)) { }

    internal SecurePairing(PairingSettings? settings, Action<PairingSettings> save, Func<X509Certificate2> identity)
    {
        _identity = identity;
        _save = save;
        _blocked = settings == null || settings.Locked;
        _settings = settings ?? new(null, []);
        _state = _blocked ? SecureState.TrustFailed : Phone == null ? SecureState.Unpaired : SecureState.Paired;
    }

    private static PairingSettings? Read(bool savedSecureFavorite)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(SecureIdentity.Settings);
            if (key == null) return savedSecureFavorite ? null : new(null, []);
            if (key.GetValue("Trust") is not string data)
                return !savedSecureFavorite && key.GetValue("Protected") == null ? new(null, []) : null;
            var settings = JsonSerializer.Deserialize<PairingSettings>(data);
            if (settings?.Reserved == null || settings.Reserved.Any(h => !ValidAddress(h))) return null;
            if (settings.Phone is { } p &&
                (p.Id == Guid.Empty || !settings.Reserved.Contains(p.Host) || !ValidAddress(p.Host) ||
                SecureIdentity.Normalize(p.ServerPin) != p.ServerPin || SecureIdentity.Normalize(p.ClientPin) != p.ClientPin))
                return null;
            return settings;
        }
        catch (Exception e) when (e is JsonException or FormatException or System.IO.IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void Write(PairingSettings settings)
    {
        using var key = Registry.CurrentUser.CreateSubKey(SecureIdentity.Settings);
        key.SetValue("Protected", 1);
        key.SetValue("Trust", JsonSerializer.Serialize(settings));
        key.Flush();
    }

    internal static bool ValidAddress(string host) =>
        IPAddress.TryParse(host, out var address) && address.ToString() == host &&
        address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
        !IPAddress.IsLoopback(address) && address.GetAddressBytes()[0] is > 0 and < 224;

    internal SecureProfile? Phone { get { lock (_sync) return _settings.Phone; } }
    internal SecureState State { get { lock (_sync) return _state; } }
    internal CancellationToken Lifetime { get { lock (_sync) return _lifetime.Token; } }
    internal bool DisableDiscovery { get { lock (_sync) return _blocked || _settings.Reserved.Length != 0; } }

    internal bool ForbidLegacy(string host)
    {
        lock (_sync)
        {
            if (_blocked || _settings.Phone != null) return true;
            if (_settings.Reserved.Length == 0) return false;
            // A hostname or alternate IP spelling must not route a forgotten phone to plaintext.
            return !IPAddress.TryParse(host, out var ip) ||
                _settings.Reserved.Contains(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4().ToString() : ip.ToString());
        }
    }

    internal bool Owns(FavoriteDevice favorite) =>
        Phone is { } p && p.Id == favorite.SecureProfileId;

    internal void CancelOperations()
    {
        lock (_sync)
        {
            _lifetime.Cancel();
            _lifetime.Dispose();
            _lifetime = new();
        }
    }

    internal void Change(SecureProfile? phone, string? pendingAddress = null)
    {
        lock (_sync)
        {
            _blocked = true;
            CancelOperations();
            var host = pendingAddress ?? phone?.Host;
            var reserved = host == null ? _settings.Reserved : _settings.Reserved.Append(host).Distinct().ToArray();
            // A crash between closing legacy sessions and approval must leave
            // the address protected, including for another CLI process.
            var next = new PairingSettings(phone, reserved, pendingAddress != null);
            _state = SecureState.TrustFailed;
            _save(next);
            _settings = next;
            _blocked = next.Locked;
            _state = _blocked ? SecureState.TrustFailed : phone == null ? SecureState.Unpaired : SecureState.Paired;
        }
        Changed?.Invoke(State);
    }

    internal void Report(SecureProfile phone, SecureState state)
    {
        lock (_sync)
        {
            // A callback from an obsolete connection cannot restore trust.
            if (!ReferenceEquals(phone, _settings.Phone) || _blocked || _state == SecureState.TrustFailed) return;
            _state = state;
            if (state == SecureState.TrustFailed) _lifetime.Cancel();
        }
        Changed?.Invoke(state);
    }

    internal X509Certificate2 OpenIdentity(SecureProfile phone)
    {
        lock (_sync)
        {
            if (_blocked || _state == SecureState.TrustFailed || !ReferenceEquals(phone, _settings.Phone))
                throw new AuthenticationException("Re-approve both fingerprints.");
            try
            {
                var leaf = _identity();
                if (leaf.HasPrivateKey && SecureIdentity.Matches(leaf, phone.ClientPin, SecureIdentity.ClientRole))
                    return leaf;
                leaf.Dispose();
            }
            catch (Exception e)
            {
                throw new AuthenticationException("PC identity unavailable.", e);
            }
            throw new AuthenticationException("PC identity changed or expired.");
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _lifetime.Cancel();
            _lifetime.Dispose();
        }
    }
}
