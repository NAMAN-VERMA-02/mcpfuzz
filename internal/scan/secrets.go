package scan

import (
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// People share reports. So mcpfuzz hides the value of every argument and environment
// variable that is named like a secret, also where the server prints it, and everything
// that has the form of a well-known token.
//
// shortcut: a secret under any other name, such as -k x, stays visible. Passing secrets
// by environment variable is safer anyway, and the docs say so.

const masked = "***"

// secretWords is what the name of a secret has in it. An author and a Keycloak realm are none.
const secretWords = `(?:token|secret|passw|passphrase|pwd|credential|cookie|dsn|connection[-_]?(?:str|ur)|pass(?:\b|_)|` +
	`keys?(?:\b|[_\d])|(?:api|access|private)[-_]?key|auth(?:\b|[_\d]|ori[sz]|[a-np-z])|(?:\b|_)pat(?:\b|_))`

var (
	secretName = regexp.MustCompile(`(?i)` + secretWords)
	// secretHeader finds "Authorization: Token x" and "Cookie: a=x; b=y", given as one argument.
	secretHeader = regexp.MustCompile(`(?i)^([\w-]*` + secretWords + `[\w-]*:\s*)(.+)$`)
	// namedSecret finds "Password=x" inside an argument.
	namedSecret = regexp.MustCompile(`(?i)([\w-]*` + secretWords + `[\w-]*["']?\s*[:=]\s*)("[^"]*"|'[^']*'|(?:(?:bearer|basic|token)\s+)?[^\s;&"']+)`)
	authScheme  = regexp.MustCompile(`(?i)^(?:bearer|basic|token|digest)\s+`)
	urlLogin    = regexp.MustCompile(`://[^/\s:@"]*:[^/\s@"]+@`) // postgres://user:password@host
	knownSecret = regexp.MustCompile(`\b(?:gh[pousr]_|github_pat_|glpat-|sk-|xox[a-z]-|npm_|AKIA|eyJ)[\w.-]{12,}|(?i:\bbearer\s+[\w.~+/=-]{8,})`)
)

// maskKnown hides well-known tokens. They all have a digit; "Bearer authentication" has none.
func maskKnown(s string) string {
	s = urlLogin.ReplaceAllString(s, "://"+masked+"@")
	return knownSecret.ReplaceAllStringFunc(s, func(m string) string {
		if strings.ContainsAny(m, "0123456789") {
			return masked
		}
		return m
	})
}

// redact returns a command as it may be shown, and the secrets it took out.
func redact(argv []string) (shown, secrets []string) {
	shown = slices.Clone(argv)
	for i, a := range argv {
		name, value, hasValue := strings.Cut(a, "=")
		u, err := url.Parse(a)
		switch {
		case err == nil && u.Host != "":
			q := u.Query()
			for k, v := range q {
				if secretName.MatchString(k) {
					secrets = append(secrets, v...)
					q.Set(k, masked)
				}
			}
			u.RawQuery = q.Encode()
			if u.User != nil {
				p, _ := u.User.Password()
				secrets = append(secrets, p, u.User.Username())
				u.User = url.User(masked)
			}
			shown[i] = strings.ReplaceAll(u.String(), url.QueryEscape(masked), masked)
		case i > 0 && strings.HasPrefix(argv[i-1], "-") && !strings.Contains(argv[i-1], "=") && secretName.MatchString(argv[i-1]):
			secrets = append(secrets, a)
			shown[i] = masked
		case hasValue && !strings.ContainsAny(name, " ;:,") && secretName.MatchString(name):
			secrets = append(secrets, value)
			shown[i] = name + "=" + masked
		case secretHeader.MatchString(a):
			secrets = append(secrets, secretHeader.FindStringSubmatch(a)[2])
			shown[i] = secretHeader.ReplaceAllString(a, "${1}"+masked)
		default:
			if text, found := redactJSON(a); len(found) > 0 {
				secrets = append(secrets, found...)
				shown[i] = text
				continue
			}
			for _, m := range namedSecret.FindAllStringSubmatch(a, -1) {
				secrets = append(secrets, strings.Trim(m[2], `"'`))
			}
			shown[i] = maskKnown(namedSecret.ReplaceAllString(a, "${1}"+masked))
		}
	}
	return shown, secrets
}

// redactJSON does the same for an argument that is JSON, or ends in it as --config={...} does.
func redactJSON(a string) (shown string, secrets []string) {
	start := max(0, strings.IndexAny(a, "{["))
	var v any
	if json.Unmarshal([]byte(a[start:]), &v) != nil {
		return a, nil
	}
	var mask func(v any, secret bool) any
	mask = func(v any, secret bool) any {
		switch x := v.(type) {
		case map[string]any:
			for k := range x {
				x[k] = mask(x[k], secret || secretName.MatchString(k))
			}
		case []any:
			for i := range x {
				x[i] = mask(x[i], secret)
			}
		case string:
			if secret {
				secrets = append(secrets, x)
				return masked
			}
			return maskKnown(x)
		case float64:
			if secret {
				b, _ := json.Marshal(x)
				secrets = append(secrets, string(b))
				return masked
			}
		}
		return v
	}
	b, err := json.Marshal(mask(v, false))
	if err != nil {
		return a, nil
	}
	return a[:start] + string(b), secrets
}

// hider returns a function that takes these secrets, and those in the environment the
// server inherits, out of a text.
func hider(secrets []string) func(string) string {
	secrets = slices.DeleteFunc(slices.Clone(secrets), func(s string) bool { return len(s) < 6 })
	for _, e := range os.Environ() {
		if name, value, _ := strings.Cut(e, "="); len(value) >= 8 && secretName.MatchString(name) {
			secrets = append(secrets, value)
		}
	}
	var forms []string
	for _, s := range secrets {
		forms = append(forms, s)
		if s = authScheme.ReplaceAllString(s, ""); len(s) >= 6 {
			forms = append(forms, s)
		}
		// Inside JSON the same text looks different, and not every language writes it alike.
		html, _ := json.Marshal(s)
		quoted, ascii := strconv.Quote(s), strconv.QuoteToASCII(s)
		for _, q := range []string{string(html), quoted, ascii, strings.ReplaceAll(quoted, "/", `\/`), strings.ReplaceAll(ascii, "/", `\/`)} {
			if q = q[1 : len(q)-1]; len(q) >= 6 {
				forms = append(forms, q)
			}
		}
	}
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) }) // one may be part of another
	var pairs []string
	for _, s := range slices.Compact(forms) {
		pairs = append(pairs, s, masked)
	}
	r := strings.NewReplacer(pairs...)
	return func(s string) string { return maskKnown(r.Replace(s)) }
}
