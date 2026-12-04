using System.IO.Pipelines;

namespace Shadowsocks.Tests;

internal static class TestPipes
{
	// Each end reads what the other one wrote. Without options a writer never waits for the reader.
	public static (IDuplexPipe Client, IDuplexPipe Server) Create(PipeOptions? options = null)
	{
		options ??= new PipeOptions(pauseWriterThreshold: 0);
		Pipe toServer = new(options);
		Pipe toClient = new(options);
		return (new DuplexPipe(toClient.Reader, toServer.Writer), new DuplexPipe(toServer.Reader, toClient.Writer));
	}
}

internal sealed record DuplexPipe(PipeReader Input, PipeWriter Output) : IDuplexPipe;
