// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.

using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using LocalNetworkScanner.Core.Models;
using LocalNetworkScanner.Core.Utilities;

namespace LocalNetworkScanner.Core.Services;

/// <summary>Reads the v8 inventory export. Addresses and endpoints are data, never actions.</summary>
public sealed class ScanSnapshotReader
{
    public const int MaximumFileBytes = 32 * 1024 * 1024;
    public const int MaximumDevices = 4_096;
    public const int MaximumNodes = 8_192;
    public const int MaximumEdges = 32_768;
    public const string LocalFileRequiredMessage = "Escolha um ficheiro num disco local, não um caminho de rede ou dispositivo.";
    public const string LocalCopyRequiredMessage = "Escolha uma cópia local do relatório, sem ligações simbólicas.";
    public const string InvalidLengthMessage = "O relatório deve ter conteúdo e não pode exceder 32 MiB.";
    public const string UnsupportedSchemaMessage = "Escolha um relatório JSON de inventário com schemaVersion 8.";
    private const int MaximumMessages = 4_096;
    private const int MaximumDeviceDetails = 1_024;
    private const int MaximumPortsPerDevice = 8_192;
    private const int MaximumObservations = 8_192;
    private const int MaximumDepth = 24;
    private const int MaximumTokens = 1_500_000;
    private static readonly DiscoveryMethod KnownMethods = Enum.GetValues<DiscoveryMethod>().Aggregate((known, method) => known | method);
    private static readonly JsonSerializerOptions ModelOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        MaxDepth = MaximumDepth,
        Converters = { new NumericIpConverter(), new JsonStringEnumConverter() }
    };

    public async Task<OfflineScanSnapshot> ReadAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        cancellationToken.ThrowIfCancellationRequested();
        string fullPath = GetLocalPath(path);
        byte[] bytes;
        InventoryFileSource source;
        await using (FileStream input = new(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 16_384, FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            long length = input.Length;
            if (length is <= 0 or > MaximumFileBytes)
                throw new InvalidDataException(InvalidLengthMessage);
            bytes = new byte[(int)length];
            await input.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
            // Using the same handle binds this identity to the bytes we actually parsed.
            source = InventoryFileSource.Capture(fullPath, input.SafeFileHandle);
        }

        OfflineScanSnapshot snapshot = await Task.Run(() => Parse(bytes, cancellationToken), cancellationToken).ConfigureAwait(false);
        return snapshot with { Source = source };
    }

    internal static string GetLocalPath(string path)
    {
        string fullPath = Path.GetFullPath(path);
        if (OperatingSystem.IsWindows())
        {
            string root = Path.GetPathRoot(fullPath)!;
            if (root.Length != 3 || !char.IsAsciiLetter(root[0]) || root[1] != ':' ||
                !InventoryFileSource.IsRegularWindowsPath(fullPath) ||
                new DriveInfo(root).DriveType is not (DriveType.Fixed or DriveType.Removable or DriveType.Ram))
                throw new InvalidDataException(LocalFileRequiredMessage);
        }

        // Check ancestors from the root down: do not follow a junction/symlink to a share.
        string current = Path.GetPathRoot(fullPath)!;
        foreach (string part in fullPath[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException(LocalCopyRequiredMessage);
        }
        return fullPath;
    }

    private static OfflineScanSnapshot Parse(ReadOnlyMemory<byte> bytes, CancellationToken token)
    {
        try
        {
            if (bytes.Span.StartsWith((ReadOnlySpan<byte>)[0xef, 0xbb, 0xbf]))
                bytes = bytes[3..];
            Preflight(bytes.Span, token);
            using JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                MaxDepth = MaximumDepth,
                AllowDuplicateProperties = false
            });
            JsonElement root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("schemaVersion", out JsonElement version) ||
                version.ValueKind != JsonValueKind.Number || !version.TryGetInt32(out int schema) || schema != 8)
                throw new InvalidDataException(UnsupportedSchemaMessage);

            LocalNetworkInterface network = ReadNetwork(root.GetProperty("network"));
            JsonElement scan = root.GetProperty("scan");
            JsonElement mapData = root.GetProperty("topologyMap");
            CheckArray(scan, "Warnings", MaximumMessages);
            CheckArray(scan, "diagnostics", MaximumMessages);
            CheckArray(mapData, "Warnings", MaximumMessages);
            CheckArray(mapData, "nodes", MaximumNodes);
            CheckArray(mapData, "edges", MaximumEdges);
            CheckArray(root, "devices", MaximumDevices);
            // v8 stores presence in the graph only. A missing flag must not become a fabricated offline state.
            foreach (JsonElement node in mapData.GetProperty("nodes").EnumerateArray())
                _ = node.GetProperty("IsOnline").GetBoolean();
            NetworkMap map = Decode<NetworkMap>(mapData);
            Dictionary<IPAddress, bool> online = ValidateMap(map, network.NetworkCidr);
            List<NetworkDevice> devices = [];
            HashSet<IPAddress> seen = [];
            foreach (JsonElement entry in root.GetProperty("devices").EnumerateArray())
            {
                token.ThrowIfCancellationRequested();
                IPAddress ip = ParseIp(Text(entry, "ip"));
                if (!seen.Add(ip) || !online.TryGetValue(ip, out bool wasOnline))
                    throw new InvalidDataException("O inventário contém um IP duplicado ou sem nó correspondente no mapa.");
                devices.Add(ReadDevice(entry, ip, wasOnline));
            }

            var diagnostics = Read<List<ScanDiagnostic>>(scan, "diagnostics");
            NetworkScanResult result = new()
            {
                NetworkInterface = network,
                StartedAt = Read<DateTimeOffset>(scan, "StartedAt"),
                CompletedAt = Read<DateTimeOffset>(scan, "CompletedAt"),
                AddressesScanned = Read<int>(scan, "AddressesScanned"),
                IsPartial = Read<bool>(scan, "IsPartial"),
                Warnings = Read<List<string>>(scan, "Warnings"),
                Diagnostics = diagnostics,
                Devices = devices,
                Infrastructure = ReadInfrastructure(root.GetProperty("infrastructure"), diagnostics)
            };
            if (result.AddressesScanned < 0 || result.CompletedAt < result.StartedAt ||
                Read<int>(scan, "devicesOnline") != devices.Count)
                throw new InvalidDataException("As datas ou contagens do scan são incoerentes.");
            token.ThrowIfCancellationRequested();
            return new OfflineScanSnapshot(result, map);
        }
        catch (Exception exception) when (exception is JsonException or FormatException or ArgumentException or
            KeyNotFoundException or InvalidOperationException or OverflowException)
        {
            throw new InvalidDataException("O relatório JSON de inventário está incompleto ou contém valores inválidos.", exception);
        }
    }

    private static void Preflight(ReadOnlySpan<byte> data, CancellationToken token)
    {
        // A short file containing millions of tiny JSON values must not become a huge DOM.
        Utf8JsonReader reader = new(data, new JsonReaderOptions { MaxDepth = MaximumDepth });
        Span<bool> arrays = stackalloc bool[MaximumDepth + 1];
        int tokens = 0;
        while (reader.Read())
        {
            if ((++tokens & 0x3ff) == 0)
                token.ThrowIfCancellationRequested();
            if (tokens > MaximumTokens || reader.ValueSpan.Length > 256 * 1024)
                throw new InvalidDataException("O relatório JSON excede os limites de leitura.");
            if (reader.TokenType is JsonTokenType.StartArray or JsonTokenType.StartObject)
                arrays[reader.CurrentDepth] = reader.TokenType == JsonTokenType.StartArray;
            else if (reader.TokenType == JsonTokenType.Null && reader.CurrentDepth > 0 && arrays[reader.CurrentDepth - 1])
                throw new InvalidDataException("O relatório JSON contém uma entrada vazia numa lista.");
        }
    }

    private static LocalNetworkInterface ReadNetwork(JsonElement data)
    {
        string cidr = Text(data, "NetworkCidr");
        (_, int prefix) = IpAddressHelper.ParseCidr(cidr);
        JsonElement wifi = data.GetProperty("wifi");
        LocalNetworkInterface network = new()
        {
            // v8 does not export the OS adapter ID, description or link type.
            Id = string.Empty,
            Description = string.Empty,
            Name = Text(data, "interfaceName"),
            IpAddress = ParseIp(Text(data, "ip")),
            SubnetMask = IpAddressHelper.PrefixToMask(prefix),
            GatewayAddress = OptionalText(data, "gateway") is { } gateway ? ParseIp(gateway) : null,
            MacAddress = Text(data, "mac"),
            VlanId = NullableValue<int>(data, "vlanId"),
            InterfaceType = NetworkInterfaceType.Unknown,
            Ssid = OptionalText(wifi, "Ssid"),
            Bssid = OptionalText(wifi, "Bssid"),
            WifiSignalPercent = NullableValue<int>(wifi, "signalPercent"),
            WifiChannel = NullableValue<int>(wifi, "channel")
        };
        if (!string.Equals(cidr, network.NetworkCidr, StringComparison.Ordinal))
            throw new InvalidDataException("O endereço da interface não corresponde à rede do relatório.");
        return network;
    }

    private static Dictionary<IPAddress, bool> ValidateMap(NetworkMap map, string networkCidr)
    {
        if (map.NetworkCidr != networkCidr || map.Nodes.Count == 0)
            throw new InvalidDataException("A topologia guardada não corresponde à rede do relatório.");
        HashSet<string> ids = new(StringComparer.Ordinal);
        Dictionary<IPAddress, bool> online = [];
        foreach (NetworkMapNode node in map.Nodes)
        {
            if (string.IsNullOrWhiteSpace(node.Id) || !ids.Add(node.Id) || !Enum.IsDefined(node.Kind))
                throw new InvalidDataException("A topologia contém um nó inválido ou um identificador duplicado.");
            if (node.IpAddress is { } ip && node.Kind is not (NetworkMapNodeKind.NetworkSegment or NetworkMapNodeKind.LldpNeighbor))
                online.TryAdd(ip, node.IsOnline);
        }
        foreach (NetworkMapEdge edge in map.Edges)
        {
            if (!ids.Contains(edge.SourceId) || !ids.Contains(edge.TargetId) ||
                !Enum.IsDefined(edge.Kind) || !Enum.IsDefined(edge.Confidence))
                throw new InvalidDataException("A topologia contém uma ligação inválida ou sem nó correspondente.");
        }
        return online;
    }

    private static NetworkDevice ReadDevice(JsonElement entry, IPAddress ip, bool wasOnline)
    {
        CheckArray(entry, "ports", MaximumPortsPerDevice);
        CheckArray(entry, "SecurityFindings", MaximumDeviceDetails);
        CheckArray(entry, "ObservedProtocols", MaximumDeviceDetails);
        CheckArray(entry, "identityEvidence", MaximumDeviceDetails);
        CheckArray(entry, "infrastructureEvidence", MaximumDeviceDetails);
        CheckArray(entry, "mdnsNames", MaximumDeviceDetails);
        CheckArray(entry, "mdnsServices", MaximumDeviceDetails);
        CheckArray(entry, "Changes", MaximumDeviceDetails);
        JsonElement wifi = entry.GetProperty("wifi");
        JsonElement ssdp = entry.GetProperty("ssdp");
        JsonElement snmp = entry.GetProperty("snmp");
        JsonElement ws = entry.GetProperty("wsDiscovery");
        JsonElement netbios = entry.GetProperty("netbios");
        NetworkDevice device = new()
        {
            IpAddress = ip,
            IsOnline = wasOnline,
            Alias = OptionalText(entry, "Alias"),
            Notes = OptionalText(entry, "Notes"),
            IsFavorite = Read<bool>(entry, "IsFavorite"),
            Hostname = OptionalText(entry, "Hostname"),
            MacAddress = OptionalText(entry, "MacAddress"),
            MacAddressSource = NullableValue<MacAddressResolutionSource>(entry, "macAddressSource"),
            Manufacturer = OptionalText(entry, "Manufacturer"),
            MacAssignee = OptionalText(entry, "MacAssignee"),
            MacRegistry = OptionalText(entry, "MacRegistry"),
            MacAssignmentPrefix = OptionalText(entry, "MacAssignmentPrefix"),
            Model = OptionalText(entry, "Model"),
            FriendlyName = OptionalText(entry, "FriendlyName"),
            SerialNumber = OptionalText(entry, "SerialNumber"),
            Firmware = OptionalText(entry, "Firmware"),
            HardwareRevision = OptionalText(entry, "HardwareRevision"),
            IdentityDescription = OptionalText(entry, "IdentityDescription"),
            IdentityConfidence = Read<ConfidenceLevel>(entry, "identityConfidence"),
            IdentityEvidence = Read<List<DeviceIdentityEvidence>>(entry, "identityEvidence"),
            IsLocallyAdministeredMac = Read<bool>(entry, "IsLocallyAdministeredMac"),
            ResponseTimeMs = NullableValue<long>(entry, "responseTimeMs"),
            ReplyTtl = NullableValue<int>(entry, "replyTtl"),
            DiscoveryMethods = ParseDiscovery(Text(entry, "discovery")),
            DeviceType = Text(entry, "DeviceType"),
            OsGuess = Text(entry, "OsGuess"),
            RiskLevel = Text(entry, "RiskLevel"),
            RiskScore = Read<int>(entry, "RiskScore"),
            SecurityFindings = Read<List<string>>(entry, "SecurityFindings"),
            ObservedProtocols = Read<List<string>>(entry, "ObservedProtocols"),
            Ports = Read<List<PortScanResult>>(entry, "ports"),
            Topology = Read<TopologyAssessment>(entry, "topology"),
            MdnsNames = Read<List<string>>(entry, "mdnsNames"),
            MdnsServices = Read<List<MdnsServiceObservation>>(entry, "mdnsServices"),
            SsdpServer = OptionalText(ssdp, "SsdpServer"),
            SsdpLocation = OptionalText(ssdp, "SsdpLocation"),
            SsdpServiceType = OptionalText(ssdp, "SsdpServiceType"),
            SsdpUniqueServiceName = OptionalText(ssdp, "SsdpUniqueServiceName"),
            SnmpDescription = OptionalText(snmp, "SnmpDescription"),
            SnmpObjectIdentifier = OptionalText(snmp, "SnmpObjectIdentifier"),
            NmapSummary = OptionalText(entry, "nmap"),
            NetBiosName = OptionalText(netbios, "NetBiosName"),
            Workgroup = OptionalText(netbios, "Workgroup"),
            WsDiscoveryTypes = OptionalText(ws, "WsDiscoveryTypes"),
            WsDiscoveryAddresses = OptionalText(ws, "WsDiscoveryAddresses"),
            WifiAccessPoint = OptionalText(wifi, "WifiAccessPoint"),
            WifiAccessPointMacAddress = OptionalText(wifi, "WifiAccessPointMacAddress"),
            WifiSignalDbm = NullableValue<int>(wifi, "WifiSignalDbm"),
            WifiChannel = NullableValue<int>(wifi, "WifiChannel"),
            WifiRadio = OptionalText(wifi, "WifiRadio"),
            InfrastructureEvidence = Read<List<InfrastructureObservation>>(entry, "infrastructureEvidence"),
            FirstSeen = Read<DateTimeOffset>(entry, "FirstSeen"),
            LastSeen = Read<DateTimeOffset>(entry, "LastSeen"),
            HistoryCompared = Read<bool>(entry, "HistoryCompared"),
            IsNew = Read<bool>(entry, "IsNew"),
            Changes = Read<List<string>>(entry, "Changes")
        };
        if (device.Ports.Any(port => port.Port is < 1 or > 65_535 || !Enum.IsDefined(port.TlsStatus)))
            throw new InvalidDataException("O relatório contém uma porta inválida.");
        if (!Enum.IsDefined(device.IdentityConfidence) ||
            (device.MacAddressSource is { } source && !Enum.IsDefined(source)) ||
            !Enum.IsDefined(device.Topology.Layer2Confidence) || !Enum.IsDefined(device.Topology.VlanConfidence) ||
            !Enum.IsDefined(device.Topology.SwitchConfidence) ||
            device.IdentityEvidence.Any(evidence => (evidence.Method & ~KnownMethods) != 0 || !Enum.IsDefined(evidence.Confidence)) ||
            device.InfrastructureEvidence.Any(HasInvalidObservation))
            throw new InvalidDataException("O relatório contém uma classificação de evidência inválida.");
        return device;
    }

    private static DiscoveryMethod ParseDiscovery(string description)
    {
        if (description == "—")
            return DiscoveryMethod.None;
        DiscoveryMethod methods = DiscoveryMethod.None;
        foreach (string label in description.Split(" + ", StringSplitOptions.None))
        {
            if (label == "INFRA")
                methods |= DiscoveryMethod.Infrastructure;
            else if (Enum.TryParse(label, ignoreCase: true, out DiscoveryMethod method) && Enum.IsDefined(method))
                methods |= method;
            else
                throw new InvalidDataException("O relatório contém um método de descoberta inválido.");
        }
        return methods;
    }

    private static InfrastructureSnapshot? ReadInfrastructure(JsonElement data, List<ScanDiagnostic> scanDiagnostics)
    {
        if (data.ValueKind == JsonValueKind.Null)
            return null;
        CheckArray(data, "diagnostics", MaximumMessages);
        CheckArray(data, "observations", MaximumObservations);
        List<ScanDiagnostic> diagnostics = [];
        Dictionary<(string Code, DiagnosticSeverity Severity, string Message), ScanDiagnostic> original = [];
        foreach (ScanDiagnostic diagnostic in scanDiagnostics)
            original.TryAdd((diagnostic.Code, diagnostic.Severity, diagnostic.Message), diagnostic);
        foreach (JsonElement saved in data.GetProperty("diagnostics").EnumerateArray())
        {
            string code = Text(saved, "code");
            string message = Text(saved, "message");
            DiagnosticSeverity severity = Read<DiagnosticSeverity>(saved, "severity");
            // The infrastructure section contains a summary, not a second full diagnostic.
            if (!original.TryGetValue((code, severity, message), out ScanDiagnostic? matching))
            {
                DiagnosticCategory category = code.Split('-') switch
                {
                    ["LNS", "USR", _] => DiagnosticCategory.User,
                    ["LNS", "DEV", _] => DiagnosticCategory.Device,
                    ["LNS", "NET", _] => DiagnosticCategory.Network,
                    ["LNS", "APP", _] => DiagnosticCategory.Application,
                    _ => throw new JsonException()
                };
                matching = new ScanDiagnostic(code, category, severity, message, "A ação recomendada não consta no resumo guardado.");
            }
            diagnostics.Add(matching);
        }
        InfrastructureSnapshot snapshot = new()
        {
            Provider = Read<InfrastructureProviderKind>(data, "provider"),
            ProviderName = Text(data, "ProviderName"),
            CollectedAt = Read<DateTimeOffset>(data, "CollectedAt"),
            IsAvailable = Read<bool>(data, "IsAvailable"),
            Observations = Read<List<InfrastructureObservation>>(data, "observations"),
            Diagnostics = diagnostics
        };
        if (!Enum.IsDefined(snapshot.Provider) || snapshot.Observations.Any(HasInvalidObservation) ||
            Read<int>(data, "observationCount") != snapshot.Observations.Count)
            throw new InvalidDataException("O relatório contém observações de infraestrutura inválidas.");
        return snapshot;
    }

    private static bool HasInvalidObservation(InfrastructureObservation observation) =>
        !Enum.IsDefined(observation.Provider) || !Enum.IsDefined(observation.Confidence);

    private static void CheckArray(JsonElement parent, string name, int limit)
    {
        JsonElement array = parent.GetProperty(name);
        if (array.ValueKind != JsonValueKind.Array || array.GetArrayLength() > limit)
            throw new InvalidDataException("O inventário ou a topologia excedem os limites de leitura.");
    }

    private static string? OptionalText(JsonElement parent, string name) => parent.GetProperty(name).GetString();
    private static string Text(JsonElement parent, string name) => OptionalText(parent, name) ?? throw new JsonException();
    private static T Read<T>(JsonElement parent, string name) => Decode<T>(parent.GetProperty(name));
    private static T Decode<T>(JsonElement value) => value.Deserialize<T>(ModelOptions) ?? throw new JsonException();
    private static T? NullableValue<T>(JsonElement parent, string name) where T : struct =>
        parent.GetProperty(name).Deserialize<T?>(ModelOptions);

    private static IPAddress ParseIp(string? value) =>
        IPAddress.TryParse(value, out IPAddress? ip) && ip.AddressFamily == AddressFamily.InterNetwork &&
        string.Equals(ip.ToString(), value, StringComparison.Ordinal)
            ? ip
            : throw new InvalidDataException("O relatório contém um endereço IPv4 inválido.");

    private sealed class NumericIpConverter : JsonConverter<IPAddress>
    {
        public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
            ParseIp(reader.GetString());

        public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options) =>
            throw new NotSupportedException();
    }
}

// Copyright (c) 2026 p-darksy-r and Local Network Scanner. Licensed under the MIT License.
