using System.Diagnostics;
using System.Net;
using System.Text;

namespace Shadowsocks.Tests;

// A sing-box process with one inbound that listens on loopback for TCP and UDP.
internal sealed class SingBox : IAsyncDisposable
{
	private readonly Process _process = new()
	{
		StartInfo = new ProcessStartInfo("sing-box", ["--disable-color", "run", "-c", "stdin"])
		{
			RedirectStandardInput = true,
			RedirectStandardOutput = true,
			RedirectStandardError = true
		}
	};

	private readonly StringBuilder _log = new();

	// Null when sing-box exits before it listens.
	private readonly TaskCompletionSource<IPEndPoint?> _tcp = new(TaskCreationOptions.RunContinuationsAsynchronously);

	private readonly TaskCompletionSource<IPEndPoint?> _udp = new(TaskCreationOptions.RunContinuationsAsynchronously);

	private SingBox()
	{
		_process.OutputDataReceived += (_, e) => OnLine(e.Data);
		_process.ErrorDataReceived += (_, e) => OnLine(e.Data);
	}

	public static bool IsAvailable { get; } = Environment.GetEnvironmentVariable("PATH") is { } path
		&& path.Split(Path.PathSeparator).Any(directory => File.Exists(Path.Join(directory, OperatingSystem.IsWindows() ? "sing-box.exe" : "sing-box")));

	// With port 0, sing-box listens on different ports for TCP and UDP.
	public IPEndPoint TcpEndPoint { get => field ?? throw new InvalidOperationException("sing-box has not started."); private set; }

	public IPEndPoint UdpEndPoint { get => field ?? throw new InvalidOperationException("sing-box has not started."); private set; }

	// Takes JSON objects. The inbound listens on 127.0.0.1, port 0.
	public static async Task<SingBox> StartAsync(string inbound, string outbound, CancellationToken cancellationToken)
	{
		SingBox singBox = new();
		singBox._process.Start();

		try
		{
			singBox._process.BeginOutputReadLine();
			singBox._process.BeginErrorReadLine();
			await singBox._process.StandardInput.WriteAsync($$"""{ "log": { "level": "info" }, "inbounds": [{{inbound}}], "outbounds": [{{outbound}}] }""".AsMemory(), cancellationToken);
			singBox._process.StandardInput.Close();

			if (await Task.WhenAll(singBox._tcp.Task, singBox._udp.Task).WaitAsync(TimeSpan.FromSeconds(10), cancellationToken) is not [{ } tcp, { } udp])
			{
				throw new InvalidOperationException("sing-box does not listen.");
			}

			singBox.TcpEndPoint = tcp;
			singBox.UdpEndPoint = udp;
			return singBox;
		}
		catch
		{
			await singBox.DisposeAsync();
			throw;
		}
	}

	public async ValueTask DisposeAsync()
	{
		_process.Kill(entireProcessTree: true);
		await _process.WaitForExitAsync();
		_process.Dispose();

		// TUnit shows the output of a test that fails.
		lock (_log)
		{
			Console.WriteLine(_log);
		}
	}

	private void OnLine(string? line)
	{
		// The end of either output means that sing-box exited.
		if (line is null)
		{
			_tcp.TrySetResult(null);
			_udp.TrySetResult(null);
			return;
		}

		lock (_log)
		{
			_log.AppendLine(line);
		}

		Report(line, "tcp server started at ", _tcp);
		Report(line, "udp server started at ", _udp);
	}

	private static void Report(string line, string started, TaskCompletionSource<IPEndPoint?> endPoint)
	{
		int index = line.IndexOf(started, StringComparison.Ordinal);

		if (index >= 0)
		{
			endPoint.TrySetResult(IPEndPoint.TryParse(line.AsSpan(index + started.Length), out IPEndPoint? value) ? value : null);
		}
	}
}
