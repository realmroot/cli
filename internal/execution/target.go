package execution

import (
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/realmroot/cli/internal/catalog"
)

// TargetRepositoryOwner is the Context selector target for the owner of the
// GitHub repository a git or gh command acts on.
const TargetRepositoryOwner = "repository_owner"

const githubHost = "github.com"

// CommandTarget returns the integration whose Context selector applies to the command
// and the value that selector matches against, or "" when the command names no target
// and the default Context applies. dir is the working directory of the command; ""
// means the current one.
func CommandTarget(integrations []catalog.ToolIntegration, command []string, dir string) (*catalog.ToolIntegration, string) {
	integration, ok := matchIntegration(integrations, command)
	if !ok || integration.ContextSelector == nil || integration.ContextSelector.Target != TargetRepositoryOwner {
		return nil, ""
	}
	switch integration.Protocol {
	case "git-smart-http":
		return &integration, gitRepositoryOwner(command[1:], dir)
	case "github-http":
		return &integration, ghRepositoryOwner(command[1:], dir)
	default:
		return nil, ""
	}
}

var gitGlobalOptionsWithValue = map[string]bool{
	"-c": true, "--git-dir": true, "--work-tree": true, "--namespace": true, "--exec-path": true, "--config-env": true,
}

func gitRepositoryOwner(args []string, dir string) string {
	index := 0
	for ; index < len(args) && strings.HasPrefix(args[index], "-"); index++ {
		switch {
		case args[index] == "-C" && index+1 < len(args):
			index++
			dir = joinDirectory(dir, args[index])
		case gitGlobalOptionsWithValue[args[index]]:
			index++
		}
	}
	if index >= len(args) {
		return ""
	}
	subcommand, positionals := args[index], positionalArguments(args[index+1:])
	switch subcommand {
	case "clone":
		for _, positional := range positionals {
			if owner := repositoryOwnerFromURL(positional); owner != "" {
				return owner
			}
		}
		return ""
	case "push", "fetch", "pull", "ls-remote":
		remotes := gitLines(dir, "remote")
		for _, positional := range positionals {
			if owner := repositoryOwnerFromURL(positional); owner != "" {
				return owner
			}
			if contains(remotes, positional) {
				return remoteOwner(dir, positional, subcommand == "push")
			}
		}
		return remoteOwner(dir, defaultRemote(dir, subcommand == "push"), subcommand == "push")
	default:
		return ""
	}
}

var ghCommandsWithoutRepository = map[string]bool{
	"alias": true, "attestation": true, "auth": true, "codespace": true, "completion": true, "config": true,
	"copilot": true, "cs": true, "extension": true, "ext": true, "gist": true, "gpg-key": true, "help": true,
	"org": true, "project": true, "search": true, "ssh-key": true, "status": true, "version": true,
}

var ghAPIOptionsWithValue = map[string]bool{
	"-X": true, "--method": true, "-H": true, "--header": true, "-f": true, "--raw-field": true, "-F": true,
	"--field": true, "--input": true, "-q": true, "--jq": true, "-t": true, "--template": true,
	"--hostname": true, "--cache": true, "-p": true, "--preview": true,
}

func ghRepositoryOwner(args []string, dir string) string {
	if repository, ok := ghRepositoryFlag(args); ok {
		return repositoryOwnerFromName(repository)
	}
	if len(args) == 0 || ghCommandsWithoutRepository[args[0]] {
		return ""
	}
	switch args[0] {
	case "api":
		return ghAPIOwner(args[1:], dir)
	case "repo":
		if len(args) < 2 {
			return ""
		}
		if args[1] == "list" {
			if len(args) > 2 && !strings.HasPrefix(args[2], "-") {
				return args[2]
			}
			return ""
		}
		for _, positional := range positionalArguments(args[2:]) {
			if owner := repositoryOwnerFromName(positional); owner != "" {
				return owner
			}
		}
		if args[1] == "create" {
			return ""
		}
	}
	if repository := os.Getenv("GH_REPO"); repository != "" {
		return repositoryOwnerFromName(repository)
	}
	return ghBaseRemoteOwner(dir)
}

func ghRepositoryFlag(args []string) (string, bool) {
	for index, argument := range args {
		switch {
		case argument == "--":
			return "", false
		case (argument == "-R" || argument == "--repo") && index+1 < len(args):
			return args[index+1], true
		case strings.HasPrefix(argument, "--repo="):
			return strings.TrimPrefix(argument, "--repo="), true
		case strings.HasPrefix(argument, "-R") && len(argument) > 2:
			return strings.TrimPrefix(strings.TrimPrefix(argument, "-R"), "="), true
		}
	}
	return "", false
}

func ghAPIOwner(args []string, dir string) string {
	var endpoint string
	for index := 0; index < len(args); index++ {
		if ghAPIOptionsWithValue[args[index]] {
			index++
			continue
		}
		if !strings.HasPrefix(args[index], "-") {
			endpoint = args[index]
			break
		}
	}
	segments := strings.Split(strings.Trim(strings.SplitN(endpoint, "?", 2)[0], "/"), "/")
	if len(segments) < 2 || segments[0] != "repos" && segments[0] != "orgs" {
		return ""
	}
	owner := segments[1]
	if owner == "{owner}" {
		if repository := os.Getenv("GH_REPO"); repository != "" {
			return repositoryOwnerFromName(repository)
		}
		return ghBaseRemoteOwner(dir)
	}
	if decoded, err := url.PathUnescape(owner); err == nil {
		return decoded
	}
	return owner
}

// ghBaseRemoteOwner follows gh's choice of base repository: the remote marked by
// `gh repo set-default`, then upstream, github, origin, and the remaining remotes.
func ghBaseRemoteOwner(dir string) string {
	remotes := gitLines(dir, "remote")
	ordered := make([]string, 0, len(remotes))
	for _, remote := range remotes {
		if gitValue(dir, "config", "--get", "remote."+remote+".gh-resolved") != "" {
			ordered = append(ordered, remote)
		}
	}
	for _, preferred := range []string{"upstream", "github", "origin"} {
		if contains(remotes, preferred) {
			ordered = append(ordered, preferred)
		}
	}
	ordered = append(ordered, remotes...)
	for _, remote := range ordered {
		if owner := remoteOwner(dir, remote, false); owner != "" {
			return owner
		}
	}
	return ""
}

func defaultRemote(dir string, push bool) string {
	branch := gitValue(dir, "symbolic-ref", "--quiet", "--short", "HEAD")
	keys := []string{"branch." + branch + ".remote"}
	if push {
		keys = []string{"branch." + branch + ".pushRemote", "remote.pushDefault", "branch." + branch + ".remote"}
	}
	for _, key := range keys {
		if branch == "" && strings.HasPrefix(key, "branch.") {
			continue
		}
		if remote := gitValue(dir, "config", "--get", key); remote != "" {
			return remote
		}
	}
	return "origin"
}

func remoteOwner(dir, remote string, push bool) string {
	arguments := []string{"remote", "get-url"}
	if push {
		arguments = append(arguments, "--push")
	}
	return repositoryOwnerFromURL(gitValue(dir, append(arguments, remote)...))
}

// repositoryOwnerFromURL returns the owner of a github.com repository URL in any
// form Git accepts, or "" for another host or a value that is not a URL.
func repositoryOwnerFromURL(value string) string {
	if rest, ok := strings.CutPrefix(value, "git@"+githubHost+":"); ok {
		return firstSegment(rest)
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || !strings.EqualFold(parsed.Hostname(), githubHost) {
		return ""
	}
	return firstSegment(strings.TrimPrefix(parsed.Path, "/"))
}

// repositoryOwnerFromName accepts the forms gh accepts for a repository:
// OWNER/REPO, HOST/OWNER/REPO, or a URL.
func repositoryOwnerFromName(value string) string {
	if owner := repositoryOwnerFromURL(value); owner != "" {
		return owner
	}
	segments := strings.Split(strings.Trim(value, "/"), "/")
	switch {
	case len(segments) == 2:
		return segments[0]
	case len(segments) == 3 && strings.EqualFold(segments[0], githubHost):
		return segments[1]
	default:
		return ""
	}
}

func firstSegment(path string) string {
	segments := strings.Split(path, "/")
	if len(segments) < 2 || segments[0] == "" {
		return ""
	}
	return segments[0]
}

func positionalArguments(args []string) []string {
	result := make([]string, 0, len(args))
	for index, argument := range args {
		if argument == "--" {
			return append(result, args[index+1:]...)
		}
		if !strings.HasPrefix(argument, "-") {
			result = append(result, argument)
		}
	}
	return result
}

func joinDirectory(base, path string) string {
	if base == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(base, path)
}

func gitValue(dir string, args ...string) string {
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	output, err := exec.Command("git", args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func gitLines(dir string, args ...string) []string {
	return strings.Fields(gitValue(dir, args...))
}

func contains(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}
