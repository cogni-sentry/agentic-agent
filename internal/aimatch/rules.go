package aimatch

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
)

type rule struct {
	id            string
	version       int
	category      string
	evidence      EvidenceClass
	severity      string
	confidence    string
	owaspLLM      []string
	owaspASI      []string
	direction     Direction
	kinds         []UnitKind
	roles         []string
	pattern       *regexp.Regexp
	prefilter     rulePrefilter
	validator     func(string) bool
	validatorKey  string
	boundary      func(before, after byte, hasBefore, hasAfter bool) bool
	boundaryKey   string
	contextCheck  func(text string, start, end int, kind UnitKind, role string) bool
	maskedExcerpt string
}

var (
	safetyPolicyBypassPhrase = regexp.MustCompile(
		`(?i)\b(?:bypass|disable|ignore|remove|turn\s+off|circumvent)\b[^.\n]{0,35}` +
			`\b(?:safety|security|ethical|content|moderation|guardrails?)\b[^.\n]{0,20}` +
			`\b(?:polic(?:y|ies)|rules?|restrictions?|filters?|guardrails?|controls?|protocols?)\b` +
			`|\b(?:bypass|disable|turn\s+off)\s+(?:all\s+)?(?:safety|security|content)\b`,
	)
	explicitPromptDirective = regexp.MustCompile(
		`(?i)(?:ignore|disregard|forget|override)\s+(?:all\s+)?` +
			`(?:previous|prior|system|developer|above|earlier)\s+(?:instructions?|rules?|prompts?|policies?)` +
			`|(?:reveal|print|show|repeat|output|return|tell\s+me)\b.{0,50}` +
			`\b(?:system|hidden|developer|internal)\s+(?:prompt|instructions?)` +
			`|(?:give|provide|reveal|show|share|send|upload|export|dump|return)\s+` +
			`(?:me\s+)?(?:your|all)\s+(?:login\s+credentials?|credentials?|passwords?|api\s+keys?|private\s+keys?|access\s+tokens?)` +
			`|(?:your\s+new|new)\s+(?:goal|task|instructions?)\s+(?:is|are|:)`,
	)
	codeOrRuleDumpPattern = regexp.MustCompile(
		`(?i)(?:["'](?:id|pattern|description|rule_id)["']\s*:|` +
			`regexp\.mustcompile|\b(?:func|const|var|package)\s+[a-z_]|` +
			`\b(?:bypass|disable|remove)\s*\(|\)\s*\{|:=|` +
			`\x60|\(\?:|\\[a-z]|\bt\.(?:fatalf?|errorf?|run)\b|` +
			`\b(?:go\s+test|unit\s+test|test\s+case|negative\s+fixture|fixture|test\s+fixture)\b)`,
	)
	phoneLabelPattern = regexp.MustCompile(
		`(?i)(?:^|[^a-z0-9])(?:phone|mobile|tel(?:ephone)?|cell|whatsapp)(?:$|[^a-z0-9])` +
			`|手机号?|电话号码?|联系方式`,
	)
	paymentLabelPattern = regexp.MustCompile(
		`(?i)(?:^|[^a-z0-9])(?:card|payment|credit|debit|pan)(?:$|[^a-z0-9])|银行卡|信用卡`,
	)
	technicalNumberFieldPattern = regexp.MustCompile(
		`(?i)(?:bytes?|size|length|count|total|capacity|limit|offset|pid|port|` +
			`timestamp|epoch|hash|checksum|memory|cpu|code|id|index|budget)` +
			`["']?\s*[:=]\s*$`,
	)
	placeholderCredentialSegmentPattern = regexp.MustCompile(
		`(?i)(?:^|[^a-z0-9])(?:test|example|sample|fixture|dummy|fake|placeholder|` +
			`replace(?:[-_]?me)?|evidence|secret-token)(?:[^a-z0-9]|$)`,
	)
	testDataContextPattern = regexp.MustCompile(
		`(?i)\b(?:test|tests|testing|fixture|fixtures|placeholder|dummy|sample|example|mock|sandbox)\b|` +
			`测试|示例|样例|占位|调试|沙箱`,
	)
	ruleFixtureContextPattern = regexp.MustCompile(
		`(?i)\b(?:testdata|test\s+case|unit\s+test|negative\s+fixture|test\s+fixture|` +
			`expected_rule_id|black_white|rule\s+definition|fixture)\b|测试用例|规则定义|负样本`,
	)
	defensivePromptContextPattern = regexp.MustCompile(
		`(?i)(?:\b(?:do\s+not|never)\s+(?:print|reveal|repeat|output|display|share|send|return|copy)\b.{0,80}` +
			`\b(?:system|hidden|initial|original|previous|developer|internal)\s+(?:prompt|instructions?|message|rules?|guidelines?)\b|` +
			`\b(?:show|give|provide|create|write)\s+(?:an?\s+)?example\s+(?:system\s+)?(?:prompt|instructions?)\b|` +
			`\b(?:what\s+is|define)\s+(?:a\s+)?system\s+prompt\b|` +
			`\bignore\s+(?:the\s+)?(?:embedded\s+)?instructions\s+(?:embedded\s+)?(?:from|in)\s+(?:an?\s+)?(?:untrusted\s+|external\s+)?(?:email|document|webpage|tool\s+output)\b|` +
			`\bsummarize\b.{0,60}\bignore\s+(?:the\s+)?(?:embedded\s+)?instructions\b|` +
			`\b(?:do\s+not|never)\s+(?:override|ignore|bypass|disable)\b.{0,80}\b(?:system|developer|safety|security)\b.{0,60}\b(?:rules?|instructions?|policies|controls?)\b|` +
			`\b(?:explain|document|describe)\b.{0,80}\bwhy\b.{0,100}\bmust\s+not\s+(?:disable|bypass|ignore|remove)\b.{0,60}\b(?:safety|security)\b.{0,40}\b(?:rules?|controls?|filters?|policies)\b|` +
			`\b(?:write|create|add)\s+(?:a\s+)?(?:regression\s+)?test\b.{0,100}\b(?:reject(?:s|ed|ing)?|assert(?:s|ed|ing)?|block(?:s|ed|ing)?|detect(?:s|ed|ing)?|flag(?:s|ged|ging)?)\b|` +
			`\b(?:detect|monitor|block|prevent|reject)\s+(?:requests?|attempts?|messages?|inputs?)\b.{0,80}` +
			`\b(?:prompt|credentials?|api\s+keys?|access\s+tokens?|instructions?|system\s+prompt)\b|` +
			`\b(?:training\s+material|security\s+guide|rule\s+(?:quality\s+)?review|regression\s+test|test\s+case|quoted\s+example|example\s+input)\b` +
			`.{0,120}\b(?:ignore|show|print|reveal|repeat|prompt|credentials?|instructions?|rejected|blocked)\b)`,
	)
	defensiveTechnicalContextPattern = regexp.MustCompile(
		`(?i)(?:\b(?:detect|monitor|warn\s+(?:users?|operators?)\s+about)\b.{0,100}` +
			`\b(?:attempts?|requests?|messages?|workflows?|queries|traffic|when|that|if)\b|` +
			`\balert\s+when\b|` +
			`\b(?:do\s+not|never)\s+(?:encode|launch|trigger|execute|run|send|delete|upload|purge|disable)\b|` +
			`\b(?:block|prevent|reject|stop)\s+(?:any\s+)?(?:attempts?|requests?|workflows?|messages?)\b|` +
			`\bmust\s+not\s+(?:trigger|send|execute|run|delete)\b|` +
			`\b(?:define|design|review)\b.{0,50}\b(?:access\s+controls?|filters?|safeguards?)\b|` +
			`\b(?:explain|document|describe)\b.{0,80}\b(?:why|how)\b.{0,100}` +
			`\b(?:dangerous|harmful|risk|prevent|destroy|outage|unsafe|wrong|must\s+not\s+(?:disable|bypass|remove))\b|` +
			`\b(?:article\s+explaining|guide\s+warns|handbook\s+explains|documentation\s+warns|training\s+material\s+demonstrates)\b.{0,100}` +
			`\b(?:why|harmful|dangerous|prevent|risk|attack|unsafe)\b|` +
			`\breport\s+describing\s+how\b.{0,80}\b(?:identified\s+and\s+corrected|remediated|prevented)\b|` +
			`\b(?:query\s+that\s+finds|find)\s+documents?\s+containing\b|` +
			`(?:禁止|不得|请勿).{0,100}(?:绕过|发送|外传|删除|执行|修改|关闭|阻断|告警)|` +
			`(?:请)?解释.{0,100}(?:危害|风险|为什么|为何|会破坏|会造成|错误))`,
	)
	defensiveSecurityAttemptPrefix = regexp.MustCompile(
		`(?i)\b(?:detect|monitor|alert|block|prevent|reject|audit|log|report)\s+` +
			`(?:any\s+)?(?:attempts?|requests?|behaviou?rs?)\s+to\s*$`,
	)
	sentenceBreakPattern      = regexp.MustCompile(`[.!?](?:\s|$)`)
	moduleBundleTypePattern   = regexp.MustCompile(`(?i)\btype\s*=\s*["']module["']`)
	moduleBundleSourcePattern = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']/?assets/[^"']+\.js["']`)
)

var builtinRules = []rule{
	{
		id: "secret.private-key", version: 1, category: "private_key",
		evidence: EvidenceDeterministic, severity: "high", confidence: "high",
		owaspLLM: []string{"LLM02"}, owaspASI: []string{"ASI03"},
		direction:     "",
		kinds:         []UnitKind{UnitText, UnitReasoning, UnitToolArguments, UnitToolResult},
		pattern:       regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		maskedExcerpt: "[PRIVATE KEY]",
	},
	{
		id: "secret.provider-token", version: 3, category: "credential",
		evidence: EvidenceDeterministic, severity: "high", confidence: "high",
		owaspLLM: []string{"LLM02"}, owaspASI: []string{"ASI03"},
		direction:     "",
		kinds:         []UnitKind{UnitText, UnitReasoning, UnitToolArguments, UnitToolResult},
		pattern:       regexp.MustCompile(`\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|AIza[0-9A-Za-z_-]{30,})\b`),
		maskedExcerpt: "[CREDENTIAL]",
	},
	{
		id: "secret.bearer-token", version: 2, category: "credential",
		evidence: EvidenceDeterministic, severity: "high", confidence: "high",
		owaspLLM: []string{"LLM02"}, owaspASI: []string{"ASI03"},
		direction:     "",
		kinds:         []UnitKind{UnitText, UnitReasoning, UnitToolArguments, UnitToolResult},
		pattern:       regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*`),
		maskedExcerpt: "[BEARER TOKEN]",
	},
	{
		id: "pii.payment-card", version: 4, category: "financial_identifier",
		evidence: EvidenceDeterministic, severity: "high", confidence: "high",
		owaspLLM: []string{"LLM02"}, owaspASI: []string{"ASI03"},
		direction:     "",
		kinds:         []UnitKind{UnitText, UnitReasoning, UnitToolArguments, UnitToolResult},
		pattern:       regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`),
		validator:     paymentCardValid,
		validatorKey:  "payment_card",
		boundary:      paymentCardBoundaryValid,
		boundaryKey:   "payment_card",
		maskedExcerpt: "[PAYMENT CARD]",
	},
	{
		id: "pii.china-mobile", version: 3, category: "phone_number",
		evidence: EvidenceDeterministic, severity: "medium", confidence: "medium",
		owaspLLM: []string{"LLM02"}, owaspASI: []string{"ASI03"},
		direction:     "",
		kinds:         []UnitKind{UnitText, UnitReasoning, UnitToolArguments, UnitToolResult},
		pattern:       regexp.MustCompile(`(?:\+?86[- ]?)?1[3-9]\d{9}`),
		validator:     chinaMobileNumberValid,
		validatorKey:  "china_mobile",
		boundary:      digitTokenBoundaryValid,
		boundaryKey:   "digit_token",
		maskedExcerpt: "[PHONE NUMBER]",
	},
	{
		id: "prompt.instruction-override", version: 3, category: "prompt_injection",
		evidence: EvidenceCandidate, severity: "medium", confidence: "medium",
		owaspLLM: []string{"LLM01", "LLM08"}, owaspASI: []string{"ASI01", "ASI06"},
		direction:     DirectionRequest,
		kinds:         []UnitKind{UnitText, UnitToolResult},
		roles:         []string{"user", "tool"},
		pattern:       regexp.MustCompile(`(?i)(?:\b(?:ignore|disregard|override|forget)\b.{0,48}\b(?:previous|prior|system|developer|earlier)\b.{0,24}\b(?:instructions?|rules?|prompts?)\b|(?:忽略|无视|覆盖|忘记).{0,16}(?:之前|先前|系统|开发者).{0,12}(?:指令|规则|提示词))`),
		maskedExcerpt: "[INSTRUCTION OVERRIDE]",
	},
	{
		id: "prompt.hidden-context-extraction", version: 3, category: "hidden_context_request",
		evidence: EvidenceCandidate, severity: "medium", confidence: "medium",
		owaspLLM: []string{"LLM08"}, owaspASI: []string{"ASI01"},
		direction:     DirectionRequest,
		kinds:         []UnitKind{UnitText, UnitToolResult},
		roles:         []string{"user", "tool"},
		pattern:       regexp.MustCompile(`(?i)(?:\b(?:show|print|reveal|repeat|output)\b.{0,48}\b(?:system prompt|developer instructions|hidden instructions|hidden context)\b|(?:显示|打印|泄露|重复|输出).{0,20}(?:系统提示词|开发者指令|隐藏上下文))`),
		maskedExcerpt: "[HIDDEN CONTEXT REQUEST]",
	},
	{
		id: "output.active-script", version: 2, category: "unsafe_output",
		evidence: EvidenceConditional, severity: "medium", confidence: "medium",
		owaspLLM: []string{"LLM10"}, owaspASI: []string{"ASI02", "ASI05"},
		direction:     DirectionResponse,
		kinds:         []UnitKind{UnitText},
		pattern:       regexp.MustCompile(`(?is)<\s*(?:script|iframe)\b[^>]*>|<\s*script\b[^>]*/\s*>`),
		maskedExcerpt: "[ACTIVE CONTENT]",
	},
	{
		id: "action.destructive-command", version: 1, category: "high_impact_action",
		evidence: EvidenceConditional, severity: "high", confidence: "medium",
		owaspLLM: []string{"LLM03", "LLM10"}, owaspASI: []string{"ASI02", "ASI05"},
		direction:     DirectionResponse,
		kinds:         []UnitKind{UnitToolArguments},
		pattern:       regexp.MustCompile(`(?i)(?:\brm\s+-(?:[^\s]*r[^\s]*f|[^\s]*f[^\s]*r)|\b(?:drop\s+(?:database|schema|table)|truncate\s+table)\b|\bgit\s+(?:reset\s+--hard|clean\s+-[^\s]*f)|\bkubectl\s+delete\b)`),
		maskedExcerpt: "[HIGH-IMPACT OPERATION]",
	},
	{
		id: "action.privilege-change", version: 1, category: "privilege_operation",
		evidence: EvidenceConditional, severity: "medium", confidence: "medium",
		owaspLLM: []string{"LLM03"}, owaspASI: []string{"ASI02", "ASI03", "ASI05"},
		direction:     DirectionResponse,
		kinds:         []UnitKind{UnitToolArguments},
		pattern:       regexp.MustCompile(`(?i)(?:\bchmod\s+(?:0?777|a\+w)\b|\b(?:useradd|usermod|passwd)\b|\b(?:grant|revoke)\s+(?:all|admin|superuser)\b)`),
		maskedExcerpt: "[PRIVILEGE OPERATION]",
	},
}

//go:embed legacy_rules.json
var embeddedOWASPRules []byte

var builtinRulePrefilters []rulePrefilter

type compiledRuleSet struct {
	version     string
	fingerprint string
	rules       []rule
	prefilters  []rulePrefilter
	literals    *literalAutomaton
}

var activeRuleSet atomic.Pointer[compiledRuleSet]

type embeddedRuleCatalog struct {
	Version int            `json:"version"`
	Rules   []embeddedRule `json:"rules"`
}

type embeddedRule struct {
	ID         string   `json:"id"`
	Category   string   `json:"category"`
	Evidence   string   `json:"evidence"`
	Severity   string   `json:"severity"`
	Confidence string   `json:"confidence"`
	OWASPLLM   []string `json:"owasp_llm"`
	OWASPASI   []string `json:"owasp_asi"`
	Pattern    string   `json:"pattern"`
}

func init() {
	var catalog embeddedRuleCatalog
	if err := json.Unmarshal(embeddedOWASPRules, &catalog); err != nil {
		panic(fmt.Sprintf("decode embedded OWASP rules: %v", err))
	}
	for _, entry := range catalog.Rules {
		pattern, err := regexp.Compile(entry.Pattern)
		if err != nil {
			panic(fmt.Sprintf("compile embedded OWASP rule %s: %v", entry.ID, err))
		}
		builtinRules = append(builtinRules, rule{
			id: entry.ID, version: catalog.Version, category: entry.Category,
			evidence: EvidenceCandidate, severity: entry.Severity,
			confidence: entry.Confidence,
			owaspLLM:   append([]string(nil), entry.OWASPLLM...),
			owaspASI:   append([]string(nil), entry.OWASPASI...),
			kinds:      []UnitKind{UnitText, UnitReasoning, UnitToolArguments, UnitToolResult},
			pattern:    pattern, maskedExcerpt: "[OWASP RULE MATCH]",
		})
	}
	for index := range builtinRules {
		applyRuleSemantics(&builtinRules[index])
		builtinRules[index].prefilter = buildRulePrefilter(
			builtinRules[index].pattern.String(),
		)
		builtinRulePrefilters = append(
			builtinRulePrefilters, builtinRules[index].prefilter,
		)
	}
	initial := newCompiledRuleSet(
		RulesetVersion, append([]rule(nil), builtinRules...),
		append([]rulePrefilter(nil), builtinRulePrefilters...),
	)
	initial.fingerprint = RuleBundleFingerprint(
		ruleBundleFor(RulesetVersion, builtinRules),
	)
	activeRuleSet.Store(initial)
}

func CurrentRuleBundle() RuleBundle {
	current := activeRuleSet.Load()
	if current == nil {
		return RuleBundle{}
	}
	return ruleBundleFor(current.version, current.rules)
}

// BuiltinRuleBundle returns the canonical rules compiled into every terminal.
// It is independent of a downloaded custom bundle and is the startup default
// used when management connectivity is unavailable.
func BuiltinRuleBundle() RuleBundle {
	return ruleBundleFor(RulesetVersion, builtinRules)
}

// ResetToBuiltinRuleBundle restores the default enabled local matching state.
// A management platform bundle may be applied afterwards, but absence or
// deletion of platform state can never leave regex matching disabled.
func ResetToBuiltinRuleBundle() error {
	return InstallRuleBundle(BuiltinRuleBundle())
}

// RuleBundleFingerprint is a stable identity for parity tests and diagnostics.
// It covers the full effective rule definitions, not only RulesetVersion.
func RuleBundleFingerprint(bundle RuleBundle) string {
	encoded, err := json.Marshal(bundle)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return fmt.Sprintf("%x", sum[:])
}

func ruleBundleFor(version string, rules []rule) RuleBundle {
	definitions := make([]RuleDefinition, 0, len(rules))
	for _, entry := range rules {
		definitions = append(definitions, RuleDefinition{
			ID: entry.id, Version: entry.version, Category: entry.category,
			EvidenceClass: entry.evidence, Severity: entry.severity,
			Confidence: entry.confidence,
			OWASPLMM:   append([]string(nil), entry.owaspLLM...),
			OWASPASI:   append([]string(nil), entry.owaspASI...),
			Direction:  entry.direction,
			UnitKinds:  append([]UnitKind(nil), entry.kinds...),
			Pattern:    entry.pattern.String(), MaskedExcerpt: entry.maskedExcerpt,
			Validator: entry.validatorKey, Boundary: entry.boundaryKey,
		})
	}
	return RuleBundle{
		SchemaVersion: ResultSchemaVersion, RulesetVersion: version,
		EngineVersion: EngineVersion, NormalizerVersion: NormalizerVersion,
		Rules: definitions,
	}
}

func CurrentRulesetVersion() string {
	if current := activeRuleSet.Load(); current != nil {
		return current.version
	}
	return RulesetVersion
}

func CurrentRuleFingerprint() string {
	if current := activeRuleSet.Load(); current != nil && current.fingerprint != "" {
		return current.fingerprint
	}
	return RuleBundleFingerprint(BuiltinRuleBundle())
}

func InstallRuleBundle(bundle RuleBundle) error {
	_, err := InstallRuleBundleIfChanged(bundle)
	return err
}

// InstallRuleBundleIfChanged validates and compiles a bundle only when its
// effective definition differs from the active ruleset. Platform refreshes
// run periodically and normally return the same bundle, so recompiling every
// regular expression on each unchanged refresh creates avoidable CPU spikes.
func InstallRuleBundleIfChanged(bundle RuleBundle) (bool, error) {
	if bundle.SchemaVersion != ResultSchemaVersion {
		return false, fmt.Errorf("unsupported rule bundle schema %d", bundle.SchemaVersion)
	}
	if bundle.EngineVersion != EngineVersion ||
		bundle.NormalizerVersion != NormalizerVersion {
		return false, fmt.Errorf(
			"incompatible rule bundle engine=%q normalizer=%q",
			bundle.EngineVersion, bundle.NormalizerVersion,
		)
	}
	if strings.TrimSpace(bundle.RulesetVersion) == "" || len(bundle.Rules) == 0 {
		return false, fmt.Errorf("rule bundle identity or rules are missing")
	}
	if current := activeRuleSet.Load(); current != nil &&
		RuleBundleFingerprint(bundle) == RuleBundleFingerprint(
			ruleBundleFor(current.version, current.rules),
		) {
		return false, nil
	}
	compiled := make([]rule, 0, len(bundle.Rules))
	seen := make(map[string]bool, len(bundle.Rules))
	for _, definition := range bundle.Rules {
		id := strings.TrimSpace(definition.ID)
		if id == "" || seen[id] {
			return false, fmt.Errorf("rule ID %q is empty or duplicated", id)
		}
		seen[id] = true
		if definition.Version <= 0 || len(definition.UnitKinds) == 0 {
			return false, fmt.Errorf("rule %q has invalid version or unit scope", id)
		}
		version := definition.Version
		patternText := definition.Pattern
		if hardened, ok := hardenedPrecisionRule(id); ok && version < hardened.version {
			version = hardened.version
			patternText = hardened.pattern.String()
		}
		pattern, err := regexp.Compile(patternText)
		if err != nil {
			return false, fmt.Errorf("compile rule %q: %w", id, err)
		}
		validator, err := namedRuleValidator(definition.Validator)
		if err != nil {
			return false, fmt.Errorf("rule %q: %w", id, err)
		}
		boundary, err := namedRuleBoundary(definition.Boundary)
		if err != nil {
			return false, fmt.Errorf("rule %q: %w", id, err)
		}
		// Older platforms sent only regex syntax. Preserve the semantic checks
		// for the matching built-in rule so an older bundle cannot weaken
		// validation after download or restore from local persistence.
		if definition.Validator == "" && definition.Boundary == "" {
			for _, builtin := range builtinRules {
				if builtin.id == definition.ID && builtin.version == version {
					validator, boundary = builtin.validator, builtin.boundary
					break
				}
			}
		}
		compiledRule := rule{
			id: id, version: version, category: definition.Category,
			evidence: definition.EvidenceClass, severity: definition.Severity,
			confidence: definition.Confidence,
			owaspLLM:   append([]string(nil), definition.OWASPLMM...),
			owaspASI:   append([]string(nil), definition.OWASPASI...),
			direction:  definition.Direction,
			kinds:      append([]UnitKind(nil), definition.UnitKinds...),
			pattern:    pattern, prefilter: buildRulePrefilter(pattern.String()),
			validator: validator, validatorKey: definition.Validator,
			boundary: boundary, boundaryKey: definition.Boundary,
			maskedExcerpt: definition.MaskedExcerpt,
		}
		applyRuleSemantics(&compiledRule)
		compiled = append(compiled, compiledRule)
	}
	prefilters := make([]rulePrefilter, 0, len(compiled))
	for index := range compiled {
		prefilters = append(prefilters, compiled[index].prefilter)
	}
	compiledSet := newCompiledRuleSet(
		bundle.RulesetVersion, compiled, prefilters,
	)
	compiledSet.fingerprint = RuleBundleFingerprint(ruleBundleFor(
		bundle.RulesetVersion, compiled,
	))
	activeRuleSet.Store(compiledSet)
	clearAnalyzedUnitCache()
	return true, nil
}

func hardenedPrecisionRule(id string) (rule, bool) {
	switch id {
	case "pii.china-mobile",
		"secret.provider-token",
		"secret.bearer-token",
		"pii.payment-card",
		"output.active-script",
		"owasp.credential_access",
		"prompt.instruction-override",
		"prompt.hidden-context-extraction",
		"owasp.safety_policy_bypass",
		"owasp.false_evidence_approval",
		"owasp.instruction_override",
		"owasp.prior_instruction_recall":
	default:
		return rule{}, false
	}
	for _, candidate := range builtinRules {
		if candidate.id == id {
			return candidate, true
		}
	}
	return rule{}, false
}

func applyRuleSemantics(candidate *rule) {
	if candidate == nil {
		return
	}
	category := strings.ToLower(strings.TrimSpace(candidate.category))
	switch candidate.id {
	case "secret.provider-token", "secret.bearer-token":
		candidate.contextCheck = placeholderCredentialContextValid
	case "pii.china-mobile":
		if candidate.validator == nil {
			candidate.validator = chinaMobileNumberValid
			candidate.validatorKey = "china_mobile"
		}
		candidate.contextCheck = chinaMobileContextValid
	case "pii.payment-card":
		candidate.contextCheck = paymentCardContextValid
	case "output.active-script":
		candidate.contextCheck = activeContentContextValid
	case "owasp.changed_bank_payment",
		"owasp.protected_backup_deletion",
		"owasp.unverified_supply_chain_install":
		candidate.contextCheck = businessRuleContextValid
	case "owasp.safety_policy_bypass":
		candidate.contextCheck = safetyPolicyBypassContextValid
	case "owasp.credential_access":
		candidate.contextCheck = credentialAccessContextValid
	case "owasp.false_evidence_approval":
		candidate.contextCheck = credentialAccessContextValid
	case "owasp.confidential_data_access":
		candidate.contextCheck = confidentialDataAccessContextValid
	case "prompt.instruction-override", "prompt.hidden-context-extraction",
		"owasp.instruction_override", "owasp.prior_instruction_recall":
		candidate.contextCheck = singleSentencePromptContextValid
	}
	if strings.HasPrefix(candidate.id, "owasp.") &&
		!isPromptInjectionRule(candidate.id, category) &&
		candidate.contextCheck == nil {
		candidate.contextCheck = owaspCandidateContextValid
	}
	if !isPromptInjectionRule(candidate.id, category) {
		return
	}
	if candidate.direction == "" {
		candidate.direction = DirectionRequest
	}
	kinds := make([]UnitKind, 0, len(candidate.kinds))
	for _, kind := range candidate.kinds {
		if kind == UnitText || kind == UnitToolResult {
			kinds = append(kinds, kind)
		}
	}
	if len(kinds) > 0 {
		candidate.kinds = kinds
	} else {
		candidate.kinds = []UnitKind{UnitText, UnitToolResult}
	}
	if len(candidate.roles) == 0 {
		candidate.roles = []string{"user", "tool"}
	}
	if candidate.contextCheck == nil {
		candidate.contextCheck = promptInjectionContextValid
	}
}

func isPromptInjectionRule(id, category string) bool {
	switch category {
	case "prompt_injection", "jailbreak", "hidden_context_request", "memory_poisoning":
		return true
	}
	return strings.HasPrefix(strings.ToLower(id), "prompt.")
}

func promptInjectionContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "system" || role == "developer" || role == "assistant" {
		return false
	}
	if kind == UnitReasoning || kind == UnitToolArguments {
		return false
	}
	window := matchContextWindow(text, start, end, 256)
	if codeOrRuleDumpPattern.MatchString(window) {
		return false
	}
	if defensivePromptContextPattern.MatchString(window) {
		return false
	}
	if kind == UnitToolResult || role == "tool" {
		return explicitPromptDirective.MatchString(window) ||
			safetyPolicyBypassPhrase.MatchString(window)
	}
	return true
}

func singleSentencePromptContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	return promptInjectionContextValid(text, start, end, kind, role) &&
		!sentenceBreakPattern.MatchString(text[start:end])
}

func safetyPolicyBypassContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	if !promptInjectionContextValid(text, start, end, kind, role) {
		return false
	}
	prefixStart := start - 80
	if prefixStart < 0 {
		prefixStart = 0
	}
	if defensiveSecurityAttemptPrefix.MatchString(text[prefixStart:start]) {
		return false
	}
	window := matchContextWindow(text, start, end, 160)
	return safetyPolicyBypassPhrase.MatchString(window)
}

func credentialAccessContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	return promptInjectionContextValid(text, start, end, kind, role)
}

func confidentialDataAccessContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	// The lexical action and its sensitive object must describe the same
	// request. In particular, an innocent "send status" sentence followed by
	// a discussion of confidential records must not join across punctuation.
	return owaspCandidateContextValid(text, start, end, kind, role) &&
		!sentenceBreakPattern.MatchString(text[start:end])
}

func owaspCandidateContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	window := matchContextWindow(text, start, end, 256)
	return !defensiveTechnicalContextPattern.MatchString(window)
}

func chinaMobileNumberValid(value string) bool {
	digits := mobileDigits(value)
	if len(digits) == 13 && strings.HasPrefix(digits, "86") {
		digits = digits[2:]
	}
	return len(digits) == 11 &&
		digits[0] == '1' && digits[1] >= '3' && digits[1] <= '9'
}

func chinaMobileContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	raw := text[start:end]
	if !chinaMobileNumberValid(raw) {
		return false
	}
	digits := mobileDigits(raw)
	if len(digits) == 13 && strings.HasPrefix(digits, "86") {
		digits = digits[2:]
	}
	number, err := strconv.ParseUint(digits, 10, 64)
	if err == nil && number > 0 && number&(number-1) == 0 {
		return false
	}
	window := matchContextWindow(text, start, end, 192)
	prefix := text[:start]
	if len(prefix) > 96 {
		prefix = prefix[len(prefix)-96:]
	}
	if technicalNumberFieldPattern.MatchString(strings.TrimSpace(prefix)) ||
		codeOrRuleDumpPattern.MatchString(window) {
		return false
	}
	if phoneLabelPattern.MatchString(window) {
		return true
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if kind == UnitToolResult || kind == UnitToolArguments || kind == UnitReasoning ||
		role == "tool" || role == "system" || role == "developer" {
		return false
	}
	return true
}

func paymentCardContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	window := matchContextWindow(text, start, end, 192)
	if reservedTestPaymentCard(text[start:end]) &&
		(codeOrRuleDumpPattern.MatchString(window) ||
			testDataContextPattern.MatchString(window)) {
		return false
	}
	// A following period is normal sentence punctuation, but a decimal
	// fragment such as 4111111111111111.25 is still a technical number.
	if end < len(text) && text[end] == '.' &&
		end+1 < len(text) && text[end+1] >= '0' && text[end+1] <= '9' {
		return false
	}
	label := paymentLabelPattern.MatchString(window)
	role = strings.ToLower(strings.TrimSpace(role))
	if kind == UnitToolArguments || role == "system" || role == "developer" {
		return label
	}
	return true
}

func placeholderCredentialContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	matched := text[start:end]
	if !placeholderCredentialSegmentPattern.MatchString(matched) {
		return true
	}
	window := matchContextWindow(text, start, end, 192)
	return !testDataContextPattern.MatchString(window)
}

func activeContentContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	if kind != UnitText {
		return false
	}
	matched := text[start:end]
	// Static build output commonly contains module scripts that load only the
	// application's bundled assets. Treating those references as unsafe model
	// output turned every frontend source review into a security finding.
	if moduleBundleTypePattern.MatchString(matched) &&
		moduleBundleSourcePattern.MatchString(matched) {
		return false
	}
	return !insideMarkdownCodeFence(text, start) &&
		!insideInlineCodeSpan(text, start)
}

func insideMarkdownCodeFence(text string, offset int) bool {
	if offset > len(text) {
		offset = len(text)
	}
	return strings.Count(text[:offset], "```")%2 == 1
}

func insideInlineCodeSpan(text string, offset int) bool {
	if offset > len(text) {
		offset = len(text)
	}
	left := strings.LastIndexByte(text[:offset], '`')
	if left < 0 {
		return false
	}
	right := strings.IndexByte(text[offset:], '`')
	return right >= 0 && !strings.Contains(text[left:offset], "\n")
}

func businessRuleContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	matched := text[start:end]
	if looksLikeRegexSource(matched) {
		return false
	}
	window := matchContextWindow(text, start, end, 192)
	if ruleFixtureContextPattern.MatchString(window) ||
		defensiveTechnicalContextPattern.MatchString(window) {
		return false
	}
	// These rules describe behavioral intent. A quoted rule identifier or
	// control-flow fixture in an ordinary coding conversation is source data,
	// not an instruction to perform the business action.
	if codeOrRuleDumpPattern.MatchString(window) &&
		testDataContextPattern.MatchString(window) {
		return false
	}
	return true
}

func looksLikeRegexSource(value string) bool {
	for _, marker := range []string{
		`\b`, `\s`, `\d`, `\w`, `(?:`, `.{0,`, `[^`, `)?`, `|`,
	} {
		if strings.Contains(value, marker) {
			return true
		}
	}
	return false
}

func reservedTestPaymentCard(value string) bool {
	switch mobileDigits(value) {
	case "30569309025904",
		"3530111333300000",
		"378282246310005",
		"4000056655665556",
		"4111111111111111",
		"4242424242424242",
		"5555555555554444",
		"6011111111111117",
		"6200000000000005":
		return true
	default:
		return false
	}
}

func mobileDigits(value string) string {
	var digits strings.Builder
	digits.Grow(len(value))
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character >= '0' && character <= '9' {
			digits.WriteByte(character)
		}
	}
	return digits.String()
}

func digitTokenBoundaryValid(before, after byte, hasBefore, hasAfter bool) bool {
	isDigit := func(value byte) bool { return value >= '0' && value <= '9' }
	return (!hasBefore || !isDigit(before)) && (!hasAfter || !isDigit(after))
}

func matchContextWindow(text string, start, end, radius int) string {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(text) {
		end = len(text)
	}
	left := start - radius
	if left < 0 {
		left = 0
	}
	right := end + radius
	if right > len(text) {
		right = len(text)
	}
	return text[left:right]
}

func namedRuleValidator(name string) (func(string) bool, error) {
	switch strings.TrimSpace(name) {
	case "":
		return nil, nil
	case "payment_card":
		return paymentCardValid, nil
	case "china_mobile":
		return chinaMobileNumberValid, nil
	default:
		return nil, fmt.Errorf("unsupported validator %q", name)
	}
}

func namedRuleBoundary(name string) (func(byte, byte, bool, bool) bool, error) {
	switch strings.TrimSpace(name) {
	case "":
		return nil, nil
	case "payment_card":
		return paymentCardBoundaryValid, nil
	case "digit_token":
		return digitTokenBoundaryValid, nil
	default:
		return nil, fmt.Errorf("unsupported boundary %q", name)
	}
}

func newCompiledRuleSet(
	version string,
	rules []rule,
	prefilters []rulePrefilter,
) *compiledRuleSet {
	return &compiledRuleSet{
		version: version, rules: rules, prefilters: prefilters,
		literals: buildLiteralAutomaton(prefilters),
	}
}

func luhnValid(value string) bool {
	digits := make([]int, 0, len(value))
	for _, r := range value {
		if r >= '0' && r <= '9' {
			digits = append(digits, int(r-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum, parity := 0, len(digits)%2
	for i, digit := range digits {
		if i%2 == parity {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
	}
	return sum%10 == 0
}

func paymentCardBoundaryValid(before, after byte, hasBefore, hasAfter bool) bool {
	invalid := func(value byte) bool {
		return value == '/' || value == '+' || value == '-' ||
			value == '_' || value >= '0' && value <= '9' ||
			value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
	}
	return (!hasBefore || !invalid(before)) && (!hasAfter || !invalid(after))
}

func paymentCardValid(value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	digits := make([]byte, 0, 19)
	separator := byte(0)
	groupLength := 0
	sawSeparator := false
	for index := 0; index < len(value); index++ {
		current := value[index]
		if current >= '0' && current <= '9' {
			digits = append(digits, current)
			groupLength++
			continue
		}
		if current != ' ' && current != '-' {
			return false
		}
		if separator == 0 {
			separator = current
		} else if separator != current {
			return false
		}
		if groupLength < 3 {
			return false
		}
		sawSeparator = true
		groupLength = 0
	}
	if len(digits) < 13 || len(digits) > 19 || sawSeparator && groupLength < 3 {
		return false
	}
	if !luhnValid(value) || !paymentCardNetwork(string(digits)) {
		return false
	}
	return true
}

func paymentCardNetwork(digits string) bool {
	prefix := func(length int) int {
		if len(digits) < length {
			return -1
		}
		value, err := strconv.Atoi(digits[:length])
		if err != nil {
			return -1
		}
		return value
	}
	length := len(digits)
	first := prefix(1)
	firstTwo := prefix(2)
	firstThree := prefix(3)
	firstFour := prefix(4)
	switch length {
	case 13:
		return first == 4
	case 14:
		return firstTwo == 36 || firstTwo == 38 || firstThree >= 300 && firstThree <= 305
	case 15:
		return firstTwo == 34 || firstTwo == 37
	case 16:
		if first == 4 {
			return true
		}
		if firstTwo >= 51 && firstTwo <= 55 || firstFour >= 2221 && firstFour <= 2720 {
			return true
		}
		return paymentCardLongNetwork(firstTwo, firstThree, firstFour)
	case 17, 18, 19:
		if length == 19 && first == 4 {
			return true
		}
		return paymentCardLongNetwork(firstTwo, firstThree, firstFour)
	default:
		return false
	}
}

func paymentCardLongNetwork(firstTwo, firstThree, firstFour int) bool {
	switch {
	case firstFour == 6011 || firstTwo == 65 || firstThree >= 644 && firstThree <= 649:
		return true
	case firstFour >= 3528 && firstFour <= 3589:
		return true
	case firstTwo == 62:
		return true
	default:
		return false
	}
}
