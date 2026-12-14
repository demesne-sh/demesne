// Deprecated: demesne's Go engine is frozen at v0.93.1, and v1 and later are Rust. From Go, use demesne.sh/go, or v0.93.1 for the frozen engine; otherwise use the demesne CLI or @demesne-sh/runtime.
module github.com/foir-io/demesne

go 1.26.1

retract (
	v0.94.0 // Published in error.
	[v1.0.0, v1.999.999] // Rust releases, which carry no Go code.
)
