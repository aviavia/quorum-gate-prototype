// Package buildinfo holds values stamped into each binary at build time.
package buildinfo

// Version is set with -ldflags "-X .../internal/buildinfo.Version=...".
var Version = "dev"
