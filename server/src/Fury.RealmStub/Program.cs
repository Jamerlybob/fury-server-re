using System.Net;
using System.Net.Sockets;
using System.Text;

const string BindAddress = "127.0.0.1";
const int Port = 18080;

int realmId = IntArg(args, "--realm-id", 1);
int status = IntArg(args, "--status", 0);
bool once = args.Contains("--once");

if (realmId < 1)
    return Fail("--realm-id must be positive");
if (status is < 0 or > 2)
    return Fail("--status must be 0 (normal), 1 (full), or 2 (unavailable)");

byte[] body = Encoding.ASCII.GetBytes($"<realmID={realmId} status={status}>");
byte[] response = BuildResponse(body);

if (args.Contains("--selftest"))
{
    string text = Encoding.ASCII.GetString(response);
    bool ok = text.StartsWith("HTTP/1.1 200 OK\r\n", StringComparison.Ordinal)
        && text.Contains($"Content-Length: {body.Length}\r\n", StringComparison.Ordinal)
        && text.EndsWith($"\r\n\r\n<realmID={realmId} status={status}>", StringComparison.Ordinal);
    Console.WriteLine(ok ? "REALMSTUB PASS" : "REALMSTUB FAIL");
    return ok ? 0 : 1;
}

var listener = new TcpListener(IPAddress.Parse(BindAddress), Port);
listener.Start();
Console.WriteLine($"listening on http://{BindAddress}:{Port}/");
Console.WriteLine($"response body: {Encoding.ASCII.GetString(body)}");

do
{
    using TcpClient client = await listener.AcceptTcpClientAsync();
    using NetworkStream stream = client.GetStream();
    string request = await ReadHeaders(stream);
    Console.WriteLine(request.TrimEnd());

    string? requestLine = request.Split("\r\n", StringSplitOptions.None).FirstOrDefault();
    if (!string.Equals(requestLine, "GET / HTTP/1.1", StringComparison.Ordinal))
    {
        byte[] bad = Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        await stream.WriteAsync(bad);
        Console.WriteLine("sent 400: expected the captured GET / HTTP/1.1 request");
        continue;
    }

    await stream.WriteAsync(response);
    Console.WriteLine($"sent 200 ({body.Length} body bytes)");
} while (!once);

listener.Stop();
return 0;

static byte[] BuildResponse(byte[] body)
{
    byte[] headers = Encoding.ASCII.GetBytes(
        "HTTP/1.1 200 OK\r\n" +
        "Content-Type: text/plain\r\n" +
        $"Content-Length: {body.Length}\r\n" +
        "Connection: close\r\n" +
        "\r\n");
    return [.. headers, .. body];
}

static async Task<string> ReadHeaders(NetworkStream stream)
{
    var bytes = new List<byte>(256);
    var one = new byte[1];
    while (bytes.Count < 8192)
    {
        int read = await stream.ReadAsync(one);
        if (read == 0) break;
        bytes.Add(one[0]);
        int n = bytes.Count;
        if (n >= 4 && bytes[n - 4] == '\r' && bytes[n - 3] == '\n'
                   && bytes[n - 2] == '\r' && bytes[n - 1] == '\n')
            return Encoding.ASCII.GetString([.. bytes]);
    }
    throw new InvalidDataException("request headers missing terminator or larger than 8192 bytes");
}

static int IntArg(string[] values, string name, int fallback)
{
    int index = Array.IndexOf(values, name);
    if (index < 0) return fallback;
    return index + 1 < values.Length && int.TryParse(values[index + 1], out int value)
        ? value
        : int.MinValue;
}

static int Fail(string message)
{
    Console.Error.WriteLine(message);
    return 2;
}
