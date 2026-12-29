module nix-relay/relay-web

go 1.26.10

require (
	github.com/coder/websocket v1.8.16
	github.com/yuin/goldmark v1.8.8
	nix-relay/relay-policy v0.0.0
)

// The policies' own tier lookup, for /wot. packages/relay-web.nix puts both
// folders in the build.
replace nix-relay/relay-policy => ../relay-policy
