using System.Buffers.Binary;
using System.IO;
using System.Text;
using USBAnywhere.Models;
using USBAnywhere.Utils;

namespace USBAnywhere.Services;

// USB/IP 1.1.1. All multibyte fields on the network are big endian.
internal static class SecureUsbip
{
    private const int DeviceSize = 312;
    private static readonly byte[] DevList = [1, 17, 128, 5, 0, 0, 0, 0];

    internal static byte[] Import(string bus)
    {
        if (bus.Length >= 32 || !InputValidator.IsValidBusId(bus) || bus.Contains('\n'))
            throw new InvalidDataException("Invalid USB/IP bus ID.");
        var request = new byte[40];
        request[0] = 1;
        request[1] = 17;
        request[2] = 128;
        request[3] = 3;
        Encoding.ASCII.GetBytes(bus, request.AsSpan(8));
        return request;
    }

    private static async Task<byte[]> ReplyAsync(Stream stream, byte operation, CancellationToken ct)
    {
        var header = new byte[8];
        // With TLS 1.3 a rejected client may see only EOF or a reset on
        // the first read. Without any authenticated reply, stop automatic
        // retries. A partial response or a later disconnect is a transport loss.
        int received;
        try
        {
            received = await stream.ReadAsync(header, ct);
            if (received == 0) throw new EndOfStreamException();
        }
        catch (IOException ex) when (!ct.IsCancellationRequested)
        {
            throw new System.Security.Authentication.AuthenticationException("No authenticated USB/IP response.", ex);
        }
        await stream.ReadExactlyAsync(header.AsMemory(received), ct);
        if (!header.AsSpan(0, 4).SequenceEqual(new byte[] { 1, 17, 0, operation }))
            throw new InvalidDataException("Unexpected USB/IP version or operation.");
        if (BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(4)) != 0)
            throw new IOException("USB/IP request denied. Check sharing and USB permission on Android.");
        return header;
    }

    private static UsbDevice Device(ReadOnlySpan<byte> bytes, string host)
    {
        var id = bytes.Slice(256, 32);
        int end = id.IndexOf((byte)0);
        if (end <= 0) throw new InvalidDataException("Invalid device bus ID.");
        var bus = Encoding.ASCII.GetString(id[..end]);
        if (!InputValidator.IsValidBusId(bus) || bus.Contains('\n'))
            throw new InvalidDataException("Invalid device bus ID.");
        var vid = BinaryPrimitives.ReadUInt16BigEndian(bytes[300..]);
        var pid = BinaryPrimitives.ReadUInt16BigEndian(bytes[302..]);
        return new UsbDevice
        {
            ServerIP = host, RemoteIp = host, BusId = bus,
            HardwareId = $"{vid:x4}:{pid:x4}", Description = $"USB Device ({vid:x4}:{pid:x4})",
            Revision = BinaryPrimitives.ReadUInt16BigEndian(bytes[304..]).ToString("x4")
        };
    }

    internal static async Task<List<UsbDevice>> ListAsync(Stream stream, string host, CancellationToken ct)
    {
        await stream.WriteAsync(DevList, ct);
        await ReplyAsync(stream, 5, ct);
        var countBytes = new byte[4];
        await stream.ReadExactlyAsync(countBytes, ct);
        var count = BinaryPrimitives.ReadUInt32BigEndian(countBytes);
        if (count > 256) throw new InvalidDataException("Oversized USB/IP inventory.");
        var devices = new List<UsbDevice>();
        var bytes = new byte[DeviceSize];
        for (var i = 0; i < count; i++)
        {
            await stream.ReadExactlyAsync(bytes, ct);
            var device = Device(bytes, host);
            if (devices.Any(d => d.BusId == device.BusId)) throw new InvalidDataException("Duplicate USB/IP bus ID.");
            devices.Add(device);
            await stream.ReadExactlyAsync(new byte[bytes[311] * 4], ct);
        }
        return devices;
    }

    internal static async Task<byte[]> ImportAsync(Stream stream, string bus, string hardwareId, string revision, CancellationToken ct)
    {
        await stream.WriteAsync(Import(bus), ct);
        var header = await ReplyAsync(stream, 3, ct);
        var bytes = new byte[DeviceSize];
        await stream.ReadExactlyAsync(bytes, ct);
        var device = Device(bytes, "");
        if (device.BusId != bus || !device.HardwareId.Equals(hardwareId, StringComparison.OrdinalIgnoreCase) ||
            !device.Revision.Equals(revision, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("The shared device changed. Refresh and select it again.");
        return [.. header, .. bytes];
    }
}
