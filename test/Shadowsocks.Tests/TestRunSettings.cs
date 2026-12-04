namespace Shadowsocks.Tests;

// Set here rather than on the command line, so that they hold however the tests are run, the Native AOT executable included.
public static class TestRunSettings
{
	[Before(HookType.TestDiscovery)]
	public static void Configure(BeforeTestDiscoveryContext context)
	{
		context.Settings.Execution.FailOnUnobservedTaskExceptions = true;

		// A connection that hangs fails its test instead of holding the run.
		context.Settings.Timeouts.DefaultTestTimeout = TimeSpan.FromMinutes(1);
	}
}
