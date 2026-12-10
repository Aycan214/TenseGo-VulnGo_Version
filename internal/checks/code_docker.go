package checks

import (
	"context"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Errtu0/vulngo/internal/codebase"
	"github.com/Errtu0/vulngo/internal/scanner"
)

var (
	ruleDockerRoot = scanner.Rule{
		ID: "docker.root-user", Title: "Container runs as root", Severity: scanner.SeverityMedium, CWE: "CWE-250", OWASP: "A05:2021",
		Description: "The image's final stage has no USER instruction, so the app runs as root inside the container. A code execution bug then gives the attacker root, which makes escaping the container and tampering with mounted files much easier.",
		Remediation: "Create an unprivileged user and switch to it at the end of the Dockerfile (USER node in the official Node images, USER 1000:1000, or a distroless :nonroot base image).",
	}
	ruleDockerLatest = scanner.Rule{
		ID: "docker.unpinned-image", Title: "Base image without a version tag", Severity: scanner.SeverityLow, CWE: "CWE-1357", OWASP: "A06:2021",
		Description: "FROM uses :latest or no tag, so every build can pull a different base image: builds stop being reproducible and a broken or compromised upstream image ships without anyone noticing.",
		Remediation: "Pin the base image to a version (node:20.11-alpine) or a digest (@sha256:...), and update it on purpose.",
	}
	ruleDockerSecret = scanner.Rule{
		ID: "docker.secret-in-image", Title: "Secrets baked into the image", Severity: scanner.SeverityHigh, CWE: "CWE-538", OWASP: "A05:2021",
		Description: "The Dockerfile copies .env files into the image or sets passwords and keys with ENV/ARG. Anyone who can pull the image (registry, CI cache, a server backup) can read them with docker history or by opening a layer.",
		Remediation: "Pass secrets at run time (environment from the orchestrator, Docker secrets, build secrets with RUN --mount=type=secret), and add .env to .dockerignore.",
	}
	ruleDockerContext = scanner.Rule{
		ID: "docker.no-dockerignore", Title: "Build context can include .env and .git", Severity: scanner.SeverityMedium, CWE: "CWE-538", OWASP: "A05:2021",
		Description: "The Dockerfile copies the whole directory (COPY . .) but no .dockerignore excludes .env files and .git, so local secrets and the whole git history can end up in the image.",
		Remediation: "Add a .dockerignore with at least .env*, .git, node_modules and other local files.",
	}
	ruleComposeDBPort = scanner.Rule{
		ID: "docker.db-port-exposed", Title: "Database port published on all interfaces", Severity: scanner.SeverityMedium, CWE: "CWE-668", OWASP: "A05:2021",
		Description: "docker-compose publishes a database or cache port (\"5432:5432\") on every network interface. On a server, Docker opens it to the internet even when ufw or firewalld blocks the port, and bots try default passwords within minutes.",
		Remediation: "Don't publish database ports; the app reaches the database over the compose network by service name. If you need access from the host, bind to localhost: \"127.0.0.1:5432:5432\".",
		References:  []string{"https://docs.docker.com/engine/network/packet-filtering-firewalls/"},
	}
	ruleComposePassword = scanner.Rule{
		ID: "docker.default-password", Title: "Database with a default password", Severity: scanner.SeverityMedium, CWE: "CWE-1392", OWASP: "A07:2021",
		Description: "A compose service sets a well-known database password (postgres, root, password, example, ...). Combined with a published port this is the most common way databases are wiped and held for ransom.",
		Remediation: "Use a long random password from an environment file that is not committed, and don't publish the port.",
	}
	ruleComposePrivileged = scanner.Rule{
		ID: "docker.privileged", Title: "Container with host-level privileges", Severity: scanner.SeverityHigh, CWE: "CWE-250", OWASP: "A05:2021",
		Description: "A service runs privileged or mounts the Docker socket. Whoever compromises that container controls the host and every other container on it.",
		Remediation: "Remove privileged: true and the /var/run/docker.sock mount; grant only the specific capability or device the service needs.",
	}
)

var (
	dockerFrom      = regexp.MustCompile(`(?im)^[ \t]*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?`)
	dockerUser      = regexp.MustCompile(`(?im)^[ \t]*USER\s+(\S+)`)
	dockerCopyEnv   = regexp.MustCompile(`(?im)^[ \t]*(?:COPY|ADD)\b[^\n]*\s\.env(?:\.[\w-]+)?(?:\s|$)`)
	dockerCopyAll   = regexp.MustCompile(`(?im)^[ \t]*(?:COPY|ADD)\s+(?:--\S+\s+)*\.\s+\S+`)
	dockerEnvSecret = regexp.MustCompile(`(?im)^[ \t]*(?:ENV|ARG)\s+([A-Za-z_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|DATABASE_URL|DB_PASS)[A-Za-z_]*)\s*[= ]\s*["']?([^\s"'$]{4,})`)
	composeFile     = regexp.MustCompile(`(?i)(?:^|/)(?:docker-)?compose(?:[.-][\w-]+)?\.ya?ml$`)
	dbImage         = regexp.MustCompile(`(?i)\b(?:postgres|postgis|mysql|mariadb|mongo|redis|valkey|elasticsearch|opensearch|rabbitmq|memcached|couchdb|cassandra|neo4j|clickhouse|influxdb|minio|mssql|sqlserver|keydb|dragonfly)\b`)
	composePort     = regexp.MustCompile(`^\s*-\s*["']?(?:(\d{1,3}(?:\.\d{1,3}){3}|\[?::1?\]?):)?(\d+)(?::\d+)?(?:/tcp)?["']?\s*$`)
	weakPassword    = regexp.MustCompile(`(?i)(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MARIADB_ROOT_PASSWORD|MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD|RABBITMQ_DEFAULT_PASS|ELASTIC_PASSWORD|MINIO_ROOT_PASSWORD)\s*[:=]\s*["']?(postgres|root|password|pass|secret|example|changeme|admin|123456|12345678|mysql|mongo|test|guest|minioadmin)["']?\s*$`)
	privileged      = regexp.MustCompile(`(?im)^[ \t]*privileged\s*:\s*true|/var/run/docker\.sock`)
)

type dockerCheck struct{ codeMarker }

// Docker checks Dockerfiles and docker-compose files.
func Docker() scanner.Check { return dockerCheck{} }

func (dockerCheck) ID() string   { return "docker" }
func (dockerCheck) Name() string { return "Docker" }
func (dockerCheck) Description() string {
	return "Dockerfiles running as root, unpinned base images, secrets copied or set in the image, COPY . . without .dockerignore; compose files publishing database ports on all interfaces, default database passwords, privileged containers and Docker socket mounts"
}
func (dockerCheck) Rules() []scanner.Rule {
	return []scanner.Rule{ruleDockerRoot, ruleDockerLatest, ruleDockerSecret, ruleDockerContext, ruleComposeDBPort, ruleComposePassword, ruleComposePrivileged}
}

func (dockerCheck) Run(ctx context.Context, t *scanner.Target) ([]scanner.Finding, error) {
	r, err := repoOf(ctx, t)
	if err != nil {
		return nil, err
	}
	var findings []scanner.Finding
	dockerfiles := r.Select(func(f *codebase.File) bool { return f.Lang == "docker" && !f.Test && !f.Generated })
	composes := r.Select(func(f *codebase.File) bool { return composeFile.MatchString(f.Path) && !f.Test })
	if len(dockerfiles) == 0 && len(composes) == 0 {
		return nil, scanner.NotApplicable("no Dockerfile or compose file")
	}
	for _, f := range dockerfiles {
		findings = append(findings, dockerfileFindings(r, f)...)
	}
	for _, f := range composes {
		findings = append(findings, composeFindings(f)...)
	}
	return findings, ctx.Err()
}

func dockerfileFindings(r *codebase.Repo, f *codebase.File) []scanner.Finding {
	text := f.Code()
	var out []scanner.Finding
	froms := dockerFrom.FindAllStringSubmatchIndex(text, -1)
	if len(froms) == 0 {
		return nil
	}
	stages := map[string]bool{}
	for _, m := range froms {
		image := text[m[2]:m[3]]
		if m[4] >= 0 {
			stages[strings.ToLower(text[m[4]:m[5]])] = true
		}
		low := strings.ToLower(image)
		if low == "scratch" || stages[low] || strings.Contains(image, "$") || strings.Contains(image, "@sha256:") {
			continue
		}
		name := image[strings.LastIndex(image, "/")+1:]
		if !strings.Contains(name, ":") || strings.HasSuffix(name, ":latest") {
			out = append(out, scanner.NewCodeFinding(ruleDockerLatest, f.Path, f.Line(m[0]), f.LineText(f.Line(m[0])), image))
		}
	}
	// The final stage decides the runtime user.
	last := froms[len(froms)-1]
	finalImage := strings.ToLower(text[last[2]:last[3]])
	final := text[last[0]:]
	users := dockerUser.FindAllStringSubmatch(final, -1)
	nonRootBase := strings.Contains(finalImage, "nonroot") || strings.Contains(finalImage, "chainguard") || strings.Contains(finalImage, "distroless") && strings.Contains(finalImage, ":nonroot")
	if !nonRootBase && (len(users) == 0 || isRootUser(users[len(users)-1][1])) {
		out = append(out, scanner.NewCodeFinding(ruleDockerRoot, f.Path, f.Line(last[0]), "final stage "+text[last[2]:last[3]]+" has no USER (or USER root)", ""))
	}
	for _, loc := range dockerCopyEnv.FindAllStringIndex(text, 5) {
		line := f.Line(loc[0])
		if strings.Contains(f.LineText(line), ".env.example") {
			continue
		}
		out = append(out, scanner.NewCodeFinding(ruleDockerSecret, f.Path, line, f.LineText(line), "copy-env"))
	}
	for _, m := range dockerEnvSecret.FindAllStringSubmatchIndex(text, 10) {
		value := text[m[4]:m[5]]
		if fakeSecret.MatchString(value) {
			continue
		}
		line := f.Line(m[0])
		out = append(out, scanner.NewCodeFinding(ruleDockerSecret, f.Path, line, text[m[2]:m[3]]+" = "+maskSecret(value), text[m[2]:m[3]]))
	}
	if loc := dockerCopyAll.FindStringIndex(text); loc != nil {
		dir := path.Dir(f.Path)
		ignore := r.File(path.Join(dir, ".dockerignore"))
		if dir == "." {
			ignore = r.File(".dockerignore")
		}
		if ignore == nil || !strings.Contains(ignore.Text(), ".env") {
			why := "no .dockerignore"
			if ignore != nil {
				why = ".dockerignore doesn't exclude .env"
			}
			out = append(out, scanner.NewCodeFinding(ruleDockerContext, f.Path, f.Line(loc[0]), f.LineText(f.Line(loc[0]))+" with "+why, ""))
		}
	}
	return out
}

func isRootUser(u string) bool {
	u = strings.ToLower(strings.Trim(u, `"'`))
	return u == "root" || u == "0" || strings.HasPrefix(u, "0:") || strings.HasPrefix(u, "root:")
}

// composeFindings reads a compose file line by line: services, their image,
// published ports and environment.
func composeFindings(f *codebase.File) []scanner.Finding {
	var out []scanner.Finding
	lines := strings.Split(f.Text(), "\n")
	dev := regexp.MustCompile(`(?i)dev|local|override|test`).MatchString(path.Base(f.Path))
	type service struct {
		name     string
		line     int
		db       bool
		ports    []int // line numbers of published ports
		portText []string
	}
	var services []*service
	var cur *service
	inServices, inPorts := false, false
	for i, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		indent := len(line) - len(strings.TrimLeft(line, " "))
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
			continue
		case indent == 0:
			inServices = strings.HasPrefix(trimmed, "services:")
			cur = nil
			continue
		case !inServices:
			continue
		case indent == 2 && strings.HasSuffix(trimmed, ":"):
			cur = &service{name: strings.TrimSuffix(trimmed, ":"), line: i + 1}
			services = append(services, cur)
			inPorts = false
			continue
		}
		if cur == nil {
			continue
		}
		if indent == 4 {
			inPorts = strings.HasPrefix(trimmed, "ports:")
		}
		if strings.HasPrefix(trimmed, "image:") && dbImage.MatchString(trimmed) {
			cur.db = true
		}
		if inPorts && indent >= 4 {
			if m := composePort.FindStringSubmatch(line); m != nil {
				host := m[1]
				if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
					cur.ports = append(cur.ports, i+1)
					cur.portText = append(cur.portText, trimmed)
				}
			}
		}
		if weakPassword.MatchString(trimmed) {
			key, _, _ := strings.Cut(strings.TrimLeft(trimmed, "- "), "=")
			key, _, _ = strings.Cut(key, ":")
			fd := scanner.NewCodeFinding(ruleComposePassword, f.Path, i+1, cur.name+": "+key+" uses a default password", cur.name+"|"+key)
			if dev {
				fd.Severity = scanner.SeverityLow
				fd.Evidence += " (development compose file)"
			}
			out = append(out, fd)
		}
		if privileged.MatchString(line) {
			out = append(out, scanner.NewCodeFinding(ruleComposePrivileged, f.Path, i+1, cur.name+": "+trimmed, cur.name+"|"+trimmed))
		}
	}
	for _, s := range services {
		if !s.db && !dbImage.MatchString(s.name) {
			continue
		}
		for j, line := range s.ports {
			fd := scanner.NewCodeFinding(ruleComposeDBPort, f.Path, line, fmt.Sprintf("%s publishes %s", s.name, s.portText[j]), s.name+"|"+s.portText[j])
			if dev {
				fd.Severity = scanner.SeverityLow
				fd.Evidence += " (development compose file; make sure it never runs on a server)"
			}
			out = append(out, fd)
		}
	}
	return out
}
