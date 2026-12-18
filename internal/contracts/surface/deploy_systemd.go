package surface

// systemd units (ADR-0066 §16.7, deployment channels): a .service unit's
// [Service] section, ExecStart (the product start and its flags; other
// Exec*= lines count when they start a product), Environment=,
// PassEnvironment= and EnvironmentFile=; and a .socket unit's [Socket]
// section, whose Exec*= lines (ExecStartPre= and the like) run commands
// with the same execution settings. A .timer or .path unit only activates
// another unit and carries no command line.

import (
	"fmt"
	"strings"
)

type unitExec struct {
	key  string
	line int
	argv []argTok
}

type systemdUnit struct {
	file     string
	execs    []unitExec
	env      []envSet
	envFiles []mountUse
}

// parseSystemdUnit reads one unit file.
func parseSystemdUnit(file, src string) (*systemdUnit, error) {
	u := &systemdUnit{file: file}
	want := "[Service]"
	if strings.HasSuffix(file, ".socket") {
		want = "[Socket]"
	}
	lines := strings.Split(src, "\n")
	section := ""
	for i := 0; i < len(lines); i++ {
		start := i
		text := strings.TrimSpace(lines[i])
		for strings.HasSuffix(text, `\`) && i+1 < len(lines) {
			i++
			text = strings.TrimSuffix(text, `\`) + " " + strings.TrimSpace(lines[i])
		}
		switch {
		case text == "" || strings.HasPrefix(text, "#") || strings.HasPrefix(text, ";"):
			continue
		case strings.HasPrefix(text, "["):
			if !strings.HasSuffix(text, "]") {
				return nil, fmt.Errorf("%s:%d: malformed section header %q", file, start+1, text)
			}
			section = text
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: %q is not Key=Value", file, start+1, text)
		}
		if section != want {
			continue
		}
		if err := u.serviceKey(strings.TrimSpace(key), strings.TrimSpace(value), start+1); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", file, start+1, err)
		}
	}
	return u, nil
}

func (u *systemdUnit) serviceKey(key, value string, line int) error {
	switch {
	case strings.HasPrefix(key, "Exec"):
		if value == "" {
			return nil // a reset
		}
		argv, err := systemdCommand(value, line)
		if err != nil {
			return err
		}
		u.execs = append(u.execs, unitExec{key: key, line: line, argv: argv})
	case key == "Environment":
		words, err := shellWords(value, line)
		if err != nil {
			return err
		}
		for _, w := range words {
			k, v, ok := strings.Cut(w.text, "=")
			if !ok || checkEnvName(k, line) != nil {
				return fmt.Errorf("environment word %q is not KEY=VALUE", w.text)
			}
			u.env = append(u.env, envSet{name: k, value: v, line: line})
		}
	case key == "PassEnvironment":
		for _, k := range strings.Fields(value) {
			u.env = append(u.env, envSet{name: k, value: "(passed from the service manager)", line: line})
		}
	case key == "EnvironmentFile":
		u.envFiles = append(u.envFiles, mountUse{target: strings.TrimPrefix(value, "-"), line: line})
	}
	return nil
}

// systemdCommand splits an Exec*= value: the executable prefixes are
// dropped (with "@" the second word is argv[0] and is dropped too),
// specifiers are only known on the host, and $VAR/${VAR} read the unit's
// environment. Shell operators are literal characters to systemd, so a line
// that relies on them is refused rather than guessed.
func systemdCommand(value string, line int) ([]argTok, error) {
	at := false
	for value != "" && strings.ContainsRune("@-:+!", rune(value[0])) {
		at = at || value[0] == '@'
		value = value[1:]
	}
	if strings.Contains(value, "$$") || strings.ContainsAny(value, ";|&<>()`") {
		return nil, fmt.Errorf("%q: \"$$\" and characters a shell would treat as operators are not modelled in a unit command line", value)
	}
	value = strings.ReplaceAll(value, "%%", "\x05")
	for i := strings.IndexByte(value, '%'); i >= 0 && i+1 < len(value); i = strings.IndexByte(value, '%') {
		value = value[:i] + markOpaque + value[i+2:]
	}
	value = strings.ReplaceAll(value, "\x05", "%")
	cmds, err := lexShell(value, line)
	if err != nil {
		return nil, err
	}
	if len(cmds) != 1 {
		return nil, fmt.Errorf("%q is not one command line", value)
	}
	argv := make([]argTok, 0, len(cmds[0]))
	for _, w := range cmds[0] {
		var b strings.Builder
		for _, g := range w.segs {
			if g.ref {
				b.WriteString(markEnvOpen + g.text + markEnvClose)
			} else {
				b.WriteString(g.text)
			}
		}
		argv = append(argv, argTok{text: b.String(), line: line})
	}
	if at && len(argv) >= 2 {
		argv = append(argv[:1], argv[2:]...)
	}
	return argv, nil
}
