#if !NET11_0_OR_GREATER
#pragma warning disable IDE0130 // The compiler looks for the types in this namespace.
namespace System.Runtime.CompilerServices;

// The compiler needs both types for a union.
[AttributeUsage(AttributeTargets.Class | AttributeTargets.Struct)]
internal sealed class UnionAttribute : Attribute;

internal interface IUnion
{
	object? Value { get; }
}
#endif
