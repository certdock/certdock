package main

import "runtime/debug"

// version is set when the release image is built:
//
//	go build -ldflags "-X main.version=v1.2.3" ./cmd/certdock
var version string

// buildVersion returns the version of this binary: the one set at build
// time, else the module version recorded by the go command (a release
// version for "go install ...@v1.2.3", a pseudo-version for a build in a git
// checkout), else "devel".
func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "devel"
}
