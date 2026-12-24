package scanner

import "github.com/ai-asset-discovery/internal/model"

func scannerTestConfig() model.DiscoveryConfig {
	return model.DiscoveryConfig{
		Scope: model.ScopeConfig{
			EnterpriseMarkers: []string{
				"/etc/", "/library/application support/claudecode/",
				"/programdata/claudecode/", "/application support/adr/",
			},
			ProjectRoots: []string{
				"dev", "src", "workspace", "workspaces", "code", "repos",
				"repositories", "projects",
			},
			ProjectFiles: []string{".mcp.json"},
			UserRoots: []string{
				".claude", ".codex", ".cursor", ".gemini", ".codeium",
				"library", ".config", "appdata",
			},
			PluginPathMarkers: []string{"/plugins/"},
		},
		MCP: model.MCPDiscoveryConfig{
			ServerKeys: []string{"mcpservers", "mcp_servers", "servers", "context_servers", "mcp"},
			PackageLaunchers: []model.MCPLauncherRule{
				{Command: "npx"}, {Command: "bunx"}, {Command: "uvx"}, {Command: "pipx"},
				{Command: "pnpm", Subcommands: []string{"dlx"}},
			},
			ContainerLaunchers:      []model.MCPLauncherRule{{Command: "docker"}, {Command: "podman"}},
			ContainerRunSubcommands: []string{"run", "container"},
			ContainerOptionsWithValue: []string{
				"--env", "-e", "--volume", "-v", "--name", "--platform",
				"--network", "--entrypoint", "-w", "--workdir",
			},
			MutableVersions: []string{"latest"},
		},
		Artifacts: model.ArtifactDiscoveryConfig{
			PluginContainerNames: []string{"cache", "marketplaces", "local", "installed", "repos", "data"},
			PluginManifestFiles: []string{
				".codex-plugin/plugin.json", ".claude-plugin/plugin.json", "plugin.json",
			},
			PlainPluginMarkers: []string{".claude/plugins"},
		},
		Redaction: model.RedactionConfig{
			SecretArgs: []string{
				"--token", "--api-key", "--apikey", "--password", "--secret",
				"-t", "authorization", "authorization:", "bearer",
			},
			SecretQueryParameters: []string{
				"access_token", "token", "api_key", "apikey", "secret", "password",
			},
			SecretPrefixes: []string{"authorization:", "bearer"},
		},
		Process: model.ProcessFilterConfig{
			RemoteTransportProcesses: []string{"ssh", "scp", "sftp", "autossh", "mosh"},
			RemoteAgentMentions:      []string{"codex", "claude", "gemini", "aider"},
			HelperPathMarkers:        []string{"crashpad_handler"},
			HelperExecutableMarkers:  []string{"codex", "chatgpt", "claude", "windsurf", "cursor"},
			IDEExtensionMarkers: []string{
				"/extensions/", "/.vscode/", "/.cursor/", "/.windsurf/",
				"/.trae/", "code-oss/extensions/",
			},
		},
	}
}

func newTestMCPScanner() *MCPScanner {
	scanner := NewMCPScanner()
	scanner.Configure(scannerTestConfig())
	return scanner
}

func newTestArtifactScanner() *ArtifactScanner {
	scanner := NewArtifactScanner()
	scanner.Configure(scannerTestConfig())
	return scanner
}

func newTestProcessScanner() *ProcessScanner {
	scanner := NewProcessScanner()
	scanner.Configure(scannerTestConfig())
	return scanner
}
