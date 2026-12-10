# Builds vulngo.exe (and the demo app) with the version stamped in.
#   .\build.ps1            -> version "dev"
#   .\build.ps1 v0.1.0     -> vulngo v0.1.0
param([string]$Version = "dev")
$ErrorActionPreference = "Stop"
$ldflags = "-s -w -X github.com/Errtu0/vulngo/internal/version.Version=$Version"
go build -trimpath -ldflags $ldflags -o vulngo.exe .
go build -trimpath -ldflags "-s -w" -o vulngo-demo-app.exe ./examples/vulnerable-app
& .\vulngo.exe --version
