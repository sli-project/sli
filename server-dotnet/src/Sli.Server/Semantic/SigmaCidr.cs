using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using Sli.Server.Semantic.Password;

namespace Sli.Server.Semantic;

internal static class SigmaCidr
{
    internal static bool TryReadAddress(string text, out IPAddress? address)
    {
        address = null;
        return text.Length is >= 2 and <= 45
            && text.AsSpan().IndexOfAnyExcept("0123456789abcdefABCDEF.:") < 0
            && PasswordNative.StrictIp(text, out address, out _);
    }

    internal static IPNetwork Parse(string text)
    {
        int slash = text.IndexOf('/');
        string addressText = slash < 0 ? text : text[..slash];
        if (!TryReadAddress(addressText, out var address) || address is null)
            throw new InvalidDataException("cidr_value_invalid");

        int width = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        int prefix = width;
        if (slash >= 0 && !TryReadPrefix(text[(slash + 1)..], width, out prefix))
            throw new InvalidDataException("cidr_value_invalid");

        // IPNetwork normalizes host bits. pySigma instead requires the base address.
        var network = new IPNetwork(address, prefix);
        if (!network.BaseAddress.Equals(address))
            throw new InvalidDataException("cidr_value_invalid");
        return network;
    }

    private static bool TryReadPrefix(string text, int width, out int prefix)
    {
        prefix = 0;
        if (text.AsSpan().IndexOfAnyExcept("0123456789") < 0
            && int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out prefix))
            return prefix <= width;
        if (width != 32 || !TryReadAddress(text, out var maskAddress)
            || maskAddress is not { AddressFamily: AddressFamily.InterNetwork })
            return false;

        uint mask = BinaryPrimitives.ReadUInt32BigEndian(maskAddress.GetAddressBytes());
        // Preserve pySigma's IPv4 netmask and hostmask interpretation.
        if (mask != 0 && mask >> 24 == 0)
            mask = ~mask;
        prefix = BitOperations.PopCount(mask);
        return mask == (prefix == 0 ? 0 : uint.MaxValue << (32 - prefix));
    }
}
