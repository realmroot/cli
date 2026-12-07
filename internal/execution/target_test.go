package execution

import (
	"os"
	"os/exec"
	"testing"

	"github.com/realmroot/cli/internal/catalog"
)

func githubIntegrations(selector *catalog.ContextSelector) []catalog.ToolIntegration {
	return []catalog.ToolIntegration{
		{ID: "git", Executables: []string{"git"}, Protocol: "git-smart-http", ContextSelector: selector},
		{ID: "gh", Executables: []string{"gh"}, Protocol: "github-http", ContextSelector: selector},
	}
}

func gitRepository(t *testing.T, remotes map[string]string) string {
	t.Helper()
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if output, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, output)
		}
	}
	run("init", "--quiet", "--initial-branch=main")
	for name, url := range remotes {
		run("remote", "add", name, url)
	}
	return dir
}

func TestCommandTargetFindsTheRepositoryOwnerOfGitAndGitHubCLICommands(t *testing.T) {
	// [spec: cli/native-tool-target-context]
	t.Setenv("GH_REPO", "")
	selector := &catalog.ContextSelector{Target: TargetRepositoryOwner, AuthorizationDetailField: "account_login"}
	repository := gitRepository(t, map[string]string{
		"origin": "https://github.com/bonaysoft/airkino.git",
		"fork":   "git@github.com:saltbo/airkino.git",
		"other":  "https://gitlab.com/example/airkino.git",
	})
	tests := []struct {
		name    string
		command []string
		want    string
	}{
		{"git push to the default remote", []string{"git", "push", "--dry-run"}, "bonaysoft"},
		{"git push to a named remote", []string{"git", "push", "--dry-run", "origin", "HEAD:refs/heads/x"}, "bonaysoft"},
		{"git push to another remote", []string{"git", "push", "fork", "main"}, "saltbo"},
		{"git fetch through -C", []string{"git", "-C", repository, "fetch", "fork"}, "saltbo"},
		{"git fetch from another host", []string{"git", "fetch", "other"}, ""},
		{"git push to a URL", []string{"git", "push", "ssh://git@github.com/realmroot/cli.git", "main"}, "realmroot"},
		{"git clone", []string{"git", "clone", "--depth", "1", "https://github.com/realmroot/adapters"}, "realmroot"},
		{"local git command", []string{"git", "commit", "-m", "change"}, ""},
		{"gh with -R", []string{"gh", "issue", "list", "-R", "realmroot/cli"}, "realmroot"},
		{"gh with --repo=", []string{"gh", "pr", "view", "1", "--repo=github.com/saltbo/zpan"}, "saltbo"},
		{"gh in the working repository", []string{"gh", "pr", "list"}, "bonaysoft"},
		{"gh api repository path", []string{"gh", "api", "-X", "GET", "/repos/realmroot/cli/pulls"}, "realmroot"},
		{"gh api placeholder", []string{"gh", "api", "repos/{owner}/{repo}"}, "bonaysoft"},
		{"gh api organization path", []string{"gh", "api", "orgs/realmroot/repos"}, "realmroot"},
		{"gh api without a repository", []string{"gh", "api", "user"}, ""},
		{"gh command without a repository", []string{"gh", "auth", "status"}, ""},
		{"gh repo view by name", []string{"gh", "repo", "view", "saltbo/zpan"}, "saltbo"},
		{"gh repo list by owner", []string{"gh", "repo", "list", "realmroot"}, "realmroot"},
		{"gh repo create without owner", []string{"gh", "repo", "create", "demo", "--private"}, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, value := CommandTarget(githubIntegrations(selector), test.command, repository)
			if got == nil || got.ContextSelector != selector || value != test.want {
				t.Fatalf("CommandTarget(%v) = %v, %q; want %q", test.command, got, value, test.want)
			}
		})
	}
}

func TestCommandTargetFollowsGitHubCLIRepositoryChoices(t *testing.T) {
	selector := &catalog.ContextSelector{Target: TargetRepositoryOwner, AuthorizationDetailField: "account_login"}
	repository := gitRepository(t, map[string]string{
		"origin":   "https://github.com/saltbo/airkino.git",
		"upstream": "https://github.com/bonaysoft/airkino.git",
	})
	t.Setenv("GH_REPO", "")
	if _, owner := CommandTarget(githubIntegrations(selector), []string{"gh", "pr", "list"}, repository); owner != "bonaysoft" {
		t.Fatalf("upstream owner = %q", owner)
	}
	if output, err := exec.Command("git", "-C", repository, "config", "remote.origin.gh-resolved", "base").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	if _, owner := CommandTarget(githubIntegrations(selector), []string{"gh", "pr", "list"}, repository); owner != "saltbo" {
		t.Fatalf("default repository owner = %q", owner)
	}
	t.Setenv("GH_REPO", "realmroot/cli")
	if _, owner := CommandTarget(githubIntegrations(selector), []string{"gh", "pr", "list"}, repository); owner != "realmroot" {
		t.Fatalf("GH_REPO owner = %q", owner)
	}
}

func TestCommandTargetIsEmptyWithoutAnAdvertisedSelector(t *testing.T) {
	repository := gitRepository(t, map[string]string{"origin": "https://github.com/bonaysoft/airkino.git"})
	for _, integrations := range [][]catalog.ToolIntegration{
		githubIntegrations(nil),
		githubIntegrations(&catalog.ContextSelector{Target: "unknown_target", AuthorizationDetailField: "account_login"}),
	} {
		if integration, owner := CommandTarget(integrations, []string{"git", "push"}, repository); integration != nil || owner != "" {
			t.Fatalf("CommandTarget = %v, %q", integration, owner)
		}
	}
}
