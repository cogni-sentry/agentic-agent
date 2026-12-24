package model

// DiscoveryConfig contains environment-specific knowledge that must be
// adaptable without rebuilding the scanner. Protocol parsing stays in code;
// vendor paths, review signals and launcher lists live in rules.
type DiscoveryConfig struct {
	ScannedSurfaces []string                `yaml:"scanned_surfaces,omitempty" json:"scanned_surfaces,omitempty"`
	OutOfScope      []string                `yaml:"out_of_scope,omitempty" json:"out_of_scope,omitempty"`
	Limits          DiscoveryLimits         `yaml:"limits" json:"limits"`
	Scope           ScopeConfig             `yaml:"scope" json:"scope"`
	MCP             MCPDiscoveryConfig      `yaml:"mcp" json:"mcp"`
	A2A             A2ADiscoveryConfig      `yaml:"a2a" json:"a2a"`
	Evidence        EvidenceDiscoveryConfig `yaml:"evidence" json:"evidence"`
	Artifacts       ArtifactDiscoveryConfig `yaml:"artifacts" json:"artifacts"`
	Review          ReviewDiscoveryConfig   `yaml:"review" json:"review"`
	Redaction       RedactionConfig         `yaml:"redaction" json:"redaction"`
	Process         ProcessFilterConfig     `yaml:"process" json:"process"`
}

type ScopeConfig struct {
	EnterpriseMarkers []string `yaml:"enterprise_markers,omitempty" json:"enterprise_markers,omitempty"`
	ProjectRoots      []string `yaml:"project_roots,omitempty" json:"project_roots,omitempty"`
	ProjectFiles      []string `yaml:"project_files,omitempty" json:"project_files,omitempty"`
	UserRoots         []string `yaml:"user_roots,omitempty" json:"user_roots,omitempty"`
	PluginPathMarkers []string `yaml:"plugin_path_markers,omitempty" json:"plugin_path_markers,omitempty"`
}

type DiscoveryLimits struct {
	MaxAssets         int `yaml:"max_assets,omitempty" json:"max_assets,omitempty"`
	MaxReviewItems    int `yaml:"max_review_items,omitempty" json:"max_review_items,omitempty"`
	MaxCoverageIssues int `yaml:"max_coverage_issues,omitempty" json:"max_coverage_issues,omitempty"`
}

type MCPDiscoveryConfig struct {
	ServerKeys                []string          `yaml:"server_keys,omitempty" json:"server_keys,omitempty"`
	PackageLaunchers          []MCPLauncherRule `yaml:"package_launchers,omitempty" json:"package_launchers,omitempty"`
	ContainerLaunchers        []MCPLauncherRule `yaml:"container_launchers,omitempty" json:"container_launchers,omitempty"`
	ContainerRunSubcommands   []string          `yaml:"container_run_subcommands,omitempty" json:"container_run_subcommands,omitempty"`
	ContainerOptionsWithValue []string          `yaml:"container_options_with_value,omitempty" json:"container_options_with_value,omitempty"`
	MutableVersions           []string          `yaml:"mutable_versions,omitempty" json:"mutable_versions,omitempty"`
	RuntimeTargets            []string          `yaml:"runtime_targets,omitempty" json:"runtime_targets,omitempty"`
	RuntimeHosts              []string          `yaml:"runtime_hosts,omitempty" json:"runtime_hosts,omitempty"`
	AllowRuntimeLocalhost     bool              `yaml:"allow_runtime_localhost,omitempty" json:"allow_runtime_localhost,omitempty"`
}

type MCPLauncherRule struct {
	Command     string   `yaml:"command" json:"command"`
	Subcommands []string `yaml:"subcommands,omitempty" json:"subcommands,omitempty"`
}

type A2ADiscoveryConfig struct {
	RemoteTargets        []string `yaml:"remote_targets,omitempty" json:"remote_targets,omitempty"`
	RemoteHosts          []string `yaml:"remote_hosts,omitempty" json:"remote_hosts,omitempty"`
	AllowRemoteLocalhost bool     `yaml:"allow_remote_localhost,omitempty" json:"allow_remote_localhost,omitempty"`
}

type EvidenceDiscoveryConfig struct {
	Paths      []EvidencePath `yaml:"paths,omitempty" json:"paths,omitempty"`
	ModelPaths []EvidencePath `yaml:"model_paths,omitempty" json:"model_paths,omitempty"`
	MaxFiles   int            `yaml:"max_files,omitempty" json:"max_files,omitempty"`
}

type EvidencePath struct {
	Path string `yaml:"path" json:"path"`
	OS   string `yaml:"os,omitempty" json:"os,omitempty"`
}

type ArtifactDiscoveryConfig struct {
	PluginContainerNames []string `yaml:"plugin_container_names,omitempty" json:"plugin_container_names,omitempty"`
	PluginManifestFiles  []string `yaml:"plugin_manifest_files,omitempty" json:"plugin_manifest_files,omitempty"`
	PlainPluginMarkers   []string `yaml:"plain_plugin_markers,omitempty" json:"plain_plugin_markers,omitempty"`
}

type ReviewDiscoveryConfig struct {
	MinimumScore int            `yaml:"minimum_score,omitempty" json:"minimum_score,omitempty"`
	Signals      []ReviewSignal `yaml:"signals,omitempty" json:"signals,omitempty"`
}

// ReviewSignal describes a generic open-world heuristic. Match is one of
// "substring" or "delimited".
type ReviewSignal struct {
	Value  string `yaml:"value" json:"value"`
	Weight int    `yaml:"weight" json:"weight"`
	Match  string `yaml:"match,omitempty" json:"match,omitempty"`
}

type RedactionConfig struct {
	SecretArgs            []string `yaml:"secret_args,omitempty" json:"secret_args,omitempty"`
	SecretQueryParameters []string `yaml:"secret_query_parameters,omitempty" json:"secret_query_parameters,omitempty"`
	SecretPrefixes        []string `yaml:"secret_prefixes,omitempty" json:"secret_prefixes,omitempty"`
}

type ProcessFilterConfig struct {
	RemoteTransportProcesses []string `yaml:"remote_transport_processes,omitempty" json:"remote_transport_processes,omitempty"`
	RemoteAgentMentions      []string `yaml:"remote_agent_mentions,omitempty" json:"remote_agent_mentions,omitempty"`
	HelperPathMarkers        []string `yaml:"helper_path_markers,omitempty" json:"helper_path_markers,omitempty"`
	HelperExecutableMarkers  []string `yaml:"helper_executable_markers,omitempty" json:"helper_executable_markers,omitempty"`
	IDEExtensionMarkers      []string `yaml:"ide_extension_markers,omitempty" json:"ide_extension_markers,omitempty"`
}
