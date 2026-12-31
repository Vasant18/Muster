package collect

import (
	"maps"
	"slices"
)

// riskyCommands are interpreters and network tools: a prefix allow rule for
// one of them allows anything.
var riskyCommands = map[string]bool{"curl": true, "wget": true, "python": true, "node": true, "bash": true, "sh": true,
	"zsh": true, "ssh": true, "nc": true, "ncat": true, "netcat": true, "socat": true, "perl": true, "ruby": true,
	"deno": true, "bun": true, "env": true, "eval": true, "sudo": true, "scp": true, "rsync": true, "ftp": true,
	"telnet": true, "powershell": true, "pwsh": true, "php": true, "osascript": true, "xargs": true, "npx": true}

// RiskyCommand reports whether the program name is an interpreter or a network
// tool.
func RiskyCommand(word string) bool { return riskyCommands[word] }

// RiskyCommands are those names, in order.
func RiskyCommands() []string { return slices.Sorted(maps.Keys(riskyCommands)) }
