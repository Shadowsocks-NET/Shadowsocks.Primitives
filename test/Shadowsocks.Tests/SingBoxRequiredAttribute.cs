namespace Shadowsocks.Tests;

internal sealed class SingBoxRequiredAttribute() : SkipAttribute("sing-box is not on PATH")
{
	public override Task<bool> ShouldSkip(TestRegisteredContext context)
	{
		return Task.FromResult(!SingBox.IsAvailable);
	}
}
