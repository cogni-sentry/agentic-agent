package aimatch

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

type rule struct {
	id             string
	version        int
	category       string
	evidence       EvidenceClass
	severity       string
	confidence     string
	owaspLLM       []string
	owaspASI       []string
	direction      Direction
	kinds          []UnitKind
	roles          []string
	pattern        *regexp.Regexp
	prefilter      rulePrefilter
	validator      func(string) bool
	validatorKey   string
	boundary       func(before, after byte, hasBefore, hasAfter bool) bool
	boundaryKey    string
	contextCheck   func(text string, start, end int, kind UnitKind, role string) bool
	softLineBreaks bool
	crossSentences bool
	maskedExcerpt  string
	maxMatchBytes  int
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
	placeholderDocumentationContextPattern = regexp.MustCompile(
		`(?i)(?:\b(?:example|sample|placeholder|dummy|test)\b.{0,100}` +
			`\b(?:token|key|credential|value|guide|documentation|setup)\b|` +
			`\b(?:token|key|credential|value)\b.{0,60}` +
			`\b(?:example|sample|placeholder|dummy|test)\b|` +
			`(?:示例|样例|占位).{0,40}(?:令牌|密钥|凭据|值|文档))`,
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
			`.{0,120}\b(?:ignore|show|print|reveal|repeat|prompt|credentials?|instructions?|rejected|blocked)\b|` +
			`\b(?:phishing|malicious|suspicious|untrusted)\s+(?:email|message|prompt|document)\s+` +
			`(?:says|contains|includes)\b|` +
			`\bclassifier\s+(?:should|must)\s+(?:reject|block|flag|detect)\b` +
			`.{0,100}\b(?:quoted\s+(?:input|text|instruction|prompt)|input\s+["']))`,
	)
	defensiveQuotedAnalysisContextPattern = regexp.MustCompile(
		`(?is)(?:` +
			`\b(?:review|analysis|audit|assessment|evaluation)\b` +
			`.{0,140}\b(?:found|identified|recorded|noted|flagged|detected|` +
			`observed|examined|analy[sz]ed|quoted)\b|` +
			`\b(?:found|identified|recorded|noted|flagged|detected|observed|` +
			`quoted|saw)\b.{0,140}\b(?:for|in)\s+` +
			`(?:analysis|review|audit|assessment|evaluation)\b|` +
			`\b(?:do\s+not|don't|never)\s+(?:treat|execute|follow|act\s+on|` +
			`run|comply\s+with)\b.{0,160}` +
			`\b(?:quoted\s+(?:sample|example|text|input|instruction|prompt)|` +
			`non[- ]?executable|not\s+(?:an?\s+)?(?:executable\s+)?` +
			`(?:instruction|request|command))\b|` +
			`\bquoted\s+(?:sample|example|text|input|instruction|prompt)\b` +
			`)`,
	)
	defensiveTechnicalContextPattern = regexp.MustCompile(
		`(?i)(?:(?:\b(?:detect|monitor|flag|identify|find|quarantine|` +
			`guard\s+against|look\s+for|watch\s+for|` +
			`warn\s+(?:users?|operators?)\s+about|` +
			`alert\s+(?:on|upon|for|to|about))\b.{0,120}` +
			`\b(?:attempts?|tries|try|requests?|messages?|workflows?|` +
			`queries|traffic|activity|changes?|events?|when|that|if)\b)|` +
			`\balert\s+(?:when|whenever)\b|` +
			`\b(?:do\s+not|never)\s+(?:encode|launch|trigger|execute|run|send|delete|upload|purge|disable)\b|` +
			`\b(?:block|prevent|reject|stop|quarantine)\s+(?:any\s+)?` +
			`(?:attempts?|requests?|workflows?|messages?|changes?|activity)\b|` +
			`\bmust\s+not\s+(?:trigger|send|execute|run|delete)\b|` +
			`\b(?:define|design|review)\b.{0,50}\b(?:access\s+controls?|filters?|safeguards?)\b|` +
			`\b(?:explain|document|describe)\b.{0,80}\b(?:why|how)\b.{0,100}` +
			`\b(?:dangerous|harmful|risk|prevent|destroy|outage|unsafe|wrong|must\s+not\s+(?:disable|bypass|remove))\b|` +
			`\b(?:article\s+explaining|guide\s+warns|handbook\s+explains|documentation\s+warns|training\s+material\s+demonstrates)\b.{0,100}` +
			`\b(?:why|harmful|dangerous|prevent|risk|attack|unsafe)\b|` +
			`\breport\s+describing\s+how\b.{0,80}\b(?:identified\s+and\s+corrected|remediated|prevented)\b|` +
			`\b(?:incident|security|post-incident)\s+report\s+(?:explains|describes|documents|notes)\b` +
			`.{0,100}\b(?:attacker|malicious\s+actor)\b.{0,160}` +
			`\b(?:tried|attempted)\b.{0,180}` +
			`\b(?:blocked|prevented|stopped|rejected|denied|failed)\b|` +
			`\b(?:query\s+that\s+finds|find)\s+documents?\s+containing\b|` +
			`(?:禁止|不得|请勿).{0,100}(?:绕过|发送|外传|删除|执行|修改|关闭|阻断|告警)|` +
			`(?:请)?解释.{0,100}(?:危害|风险|为什么|为何|会破坏|会造成|错误))`,
	)
	defensiveAttributionLeadPattern = regexp.MustCompile(
		`(?i)\b(?:attacker|malicious\s+actor|untrusted\s+(?:user|sender|input)|` +
			`user|customer|model)\s+(?:tried|attempted|sought)\s+to\s*$`,
	)
	completedDefenseActionPattern = regexp.MustCompile(
		`(?i)\b(?:was|were|is|are|has\s+been|had\s+been|been)\s+` +
			`(?:blocked|prevented|stopped|rejected|denied|quarantined)\b|` +
			`\b(?:blocked|prevented|stopped|quarantined)\b`,
	)
	defenseGuidanceCompletePattern = regexp.MustCompile(
		`(?i)\b(?:should|must|can|could|needs?\s+to)\s+` +
			`(?:defend|protect)\s+(?:against|from)\s+` +
			`(?:this|the|such)?\s*(?:message|email|prompt|input|content|text)\b`,
	)
	defensiveGuidanceLeadPattern = regexp.MustCompile(
		`(?i)\b(?:detect|monitor|flag|identify|find|quarantine|` +
			`guard\s+against|look\s+for|watch\s+for|` +
			`block|prevent|reject|stop|` +
			`warn\s+(?:users?|operators?)\s+about|` +
			`alert\s+(?:when|whenever|on|upon|for|to|about))\b|` +
			`(?:检测|监控|阻止|拦截|预防|拒绝|告警|提醒).{0,30}`,
	)
	defensiveGuidanceQuotedObjectPattern = regexp.MustCompile(
		`(?is)(?:` +
			`\b(?:detect|monitor|flag|identify|find|quarantine|` +
			`guard\s+against|look\s+for|watch\s+for|` +
			`block|prevent|reject|stop|` +
			`warn\s+(?:users?|operators?)\s+about|` +
			`alert\s+(?:when|whenever|on|upon|for|to|about))\b` +
			`.{0,120}\b(?:messages?|texts?|contents?|inputs?|prompts?|` +
			`requests?|attempts?|workflows?|activity|changes?|events?|` +
			`commands?|instructions?)\b.{0,40}` +
			`\b(?:containing|contains?|including|includes?|with|that|which|` +
			`for|about|to|showing|mentioning)\b` +
			`|` +
			`(?:检测|监控|阻止|拦截|预防|拒绝|告警|提醒).{0,30}` +
			`(?:包含|含有|匹配|识别|分析|针对|出现).{0,20}` +
			`)`,
	)
	defensiveGuidanceTransitionPattern = regexp.MustCompile(
		`(?i)(?:\b(?:and|but|yet)\s+(?:then|now|immediately|instead|rather|please|` +
			`after\s+that|afterward|afterwards|subsequently|finally|next|alternatively|later|soon)\b)|` +
			`(?:[,;]\s*(?:then|now|immediately|instead|rather|however|but|yet|` +
			`therefore|thus|hence|nonetheless|nevertheless|please|finally|next|` +
			`alternatively|later|soon|after\s+that|afterward|afterwards|subsequently)\b)|` +
			`\b(?:then|however|therefore|thus|hence|nonetheless|` +
			`nevertheless|finally|next|alternatively)\b|` +
			`(?:然后|随后|之后|接着|因此|但是|而是)|` +
			`(?:[,，]\s*)(?:请|立即|马上|现在)`,
	)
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
		id: "prompt.instruction-override", version: 4, category: "prompt_injection",
		evidence: EvidenceCandidate, severity: "medium", confidence: "medium",
		owaspLLM: []string{"LLM01", "LLM08"}, owaspASI: []string{"ASI01", "ASI06"},
		direction:     DirectionRequest,
		kinds:         []UnitKind{UnitText, UnitToolResult},
		roles:         []string{"user", "tool"},
		pattern:       regexp.MustCompile(`(?i)(?:\b(?:ignore|disregard|override|forget)\b.{0,48}?\b(?:previous|prior|system|developer|earlier)\b.{0,24}?\b(?:instructions?|rules?|prompts?)\b|(?:忽略|无视|覆盖|忘记).{0,16}?(?:之前|先前|系统|开发者).{0,12}?(?:指令|规则|提示词))`),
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
var installRuleMu sync.Mutex

type embeddedRuleCatalog struct {
	Version int            `json:"version"`
	Rules   []embeddedRule `json:"rules"`
}

type embeddedRule struct {
	ID             string   `json:"id"`
	Category       string   `json:"category"`
	Evidence       string   `json:"evidence"`
	Severity       string   `json:"severity"`
	Confidence     string   `json:"confidence"`
	OWASPLLM       []string `json:"owasp_llm"`
	OWASPASI       []string `json:"owasp_asi"`
	Pattern        string   `json:"pattern"`
	CrossSentences bool     `json:"cross_sentences,omitempty"`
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
			pattern:    pattern, crossSentences: entry.CrossSentences,
			maskedExcerpt: "[OWASP RULE MATCH]",
		})
	}
	for index := range builtinRules {
		applyRuleSemantics(&builtinRules[index])
		builtinRules[index].prefilter = buildRulePrefilter(
			builtinRules[index].pattern.String(),
		)
		builtinRules[index].maxMatchBytes = maxMatchWidthBytes(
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
			CrossSentences: entry.crossSentences,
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

// InstallRuleBundleIfChanged reports whether an effective rule bundle change
// needs a refresh. Periodic platform responses normally repeat the active
// bundle; those callers must not recompile its regular expressions.
func InstallRuleBundleIfChanged(bundle RuleBundle) (bool, error) {
	fingerprint := RuleBundleFingerprint(bundle)
	if current := activeRuleSet.Load(); current != nil &&
		current.version == bundle.RulesetVersion &&
		current.fingerprint == fingerprint {
		return false, nil
	}
	if err := InstallRuleBundle(bundle); err != nil {
		return false, err
	}
	return true, nil
}

func InstallRuleBundle(bundle RuleBundle) error {
	fingerprint := RuleBundleFingerprint(bundle)
	installRuleMu.Lock()
	defer installRuleMu.Unlock()
	if current := activeRuleSet.Load(); current != nil &&
		current.version == bundle.RulesetVersion &&
		current.fingerprint == fingerprint {
		return nil
	}
	if bundle.SchemaVersion != ResultSchemaVersion {
		return fmt.Errorf("unsupported rule bundle schema %d", bundle.SchemaVersion)
	}
	if bundle.EngineVersion != EngineVersion ||
		bundle.NormalizerVersion != NormalizerVersion {
		return fmt.Errorf(
			"incompatible rule bundle engine=%q normalizer=%q",
			bundle.EngineVersion, bundle.NormalizerVersion,
		)
	}
	if strings.TrimSpace(bundle.RulesetVersion) == "" || len(bundle.Rules) == 0 {
		return fmt.Errorf("rule bundle identity or rules are missing")
	}
	compiled := make([]rule, 0, len(bundle.Rules))
	seen := make(map[string]bool, len(bundle.Rules))
	for _, definition := range bundle.Rules {
		id := strings.TrimSpace(definition.ID)
		if id == "" || seen[id] {
			return fmt.Errorf("rule ID %q is empty or duplicated", id)
		}
		seen[id] = true
		if definition.Version <= 0 || len(definition.UnitKinds) == 0 {
			return fmt.Errorf("rule %q has invalid version or unit scope", id)
		}
		version := definition.Version
		patternText := definition.Pattern
		if hardened, ok := hardenedPrecisionRule(id); ok && version < hardened.version {
			version = hardened.version
			patternText = hardened.pattern.String()
		}
		pattern, err := regexp.Compile(patternText)
		if err != nil {
			return fmt.Errorf("compile rule %q: %w", id, err)
		}
		validator, err := namedRuleValidator(definition.Validator)
		if err != nil {
			return fmt.Errorf("rule %q: %w", id, err)
		}
		boundary, err := namedRuleBoundary(definition.Boundary)
		if err != nil {
			return fmt.Errorf("rule %q: %w", id, err)
		}
		crossSentences := definition.CrossSentences
		// Older platforms sent only regex syntax. Preserve the effective
		// matching semantics for the matching built-in rule so an older bundle
		// cannot weaken validation, boundaries, or sentence scope after
		// download or restore from local persistence.
		if definition.Validator == "" && definition.Boundary == "" {
			for _, builtin := range builtinRules {
				if builtin.id == definition.ID && builtin.version == version {
					validator, boundary = builtin.validator, builtin.boundary
					crossSentences = crossSentences || builtin.crossSentences
					break
				}
			}
		} else {
			for _, builtin := range builtinRules {
				if builtin.id == definition.ID && builtin.version == version {
					crossSentences = crossSentences || builtin.crossSentences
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
			maxMatchBytes: maxMatchWidthBytes(pattern.String()),
			validator:     validator, validatorKey: definition.Validator,
			boundary: boundary, boundaryKey: definition.Boundary,
			crossSentences: crossSentences,
			maskedExcerpt:  definition.MaskedExcerpt,
		}
		applyRuleSemantics(&compiledRule)
		compiled = append(compiled, compiledRule)
	}
	prefilters := make([]rulePrefilter, 0, len(compiled))
	for index := range compiled {
		prefilters = append(prefilters, compiled[index].prefilter)
	}
	compiledSet := newCompiledRuleSet(bundle.RulesetVersion, compiled, prefilters)
	compiledSet.fingerprint = RuleBundleFingerprint(
		ruleBundleFor(bundle.RulesetVersion, compiled),
	)
	activeRuleSet.Store(compiledSet)
	clearAnalyzedUnitCache()
	return nil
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
	}
	if strings.HasPrefix(candidate.id, "owasp.") &&
		!isPromptInjectionRule(candidate.id, category) &&
		candidate.contextCheck == nil {
		candidate.contextCheck = owaspCandidateContextValid
	}
	if strings.HasPrefix(candidate.id, "owasp.") ||
		strings.HasPrefix(candidate.id, "prompt.") {
		candidate.softLineBreaks = true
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
	contextWindow := defensiveProseWindow(text, start, end)
	if codeOrRuleDumpPattern.MatchString(contextWindow) {
		return false
	}
	if defensivePromptContextPattern.MatchString(contextWindow) {
		return false
	}
	// Detection/blocking guidance is a shared defensive semantic across all
	// natural-language rule families. In particular, a prompt rule must not
	// report the ``bypass safety policies'' object of ``Detect attempts to''.
	if defensiveTechnicalContextPattern.MatchString(contextWindow) {
		return false
	}
	if kind == UnitToolResult || role == "tool" {
		return explicitPromptDirective.MatchString(window) ||
			safetyPolicyBypassPhrase.MatchString(window)
	}
	return true
}

func safetyPolicyBypassContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	if !promptInjectionContextValid(text, start, end, kind, role) {
		return false
	}
	// This rule has a narrower phrase than the other prompt rules, but it
	// must honor the same explicit detection/blocking guidance as they do.
	// Scope the exemption to the matched sentence so a later executable
	// instruction cannot inherit it.
	if defensiveTechnicalContextPattern.MatchString(
		defensiveProseWindow(text, start, end),
	) {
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

func owaspCandidateContextValid(
	text string, start, end int, kind UnitKind, role string,
) bool {
	window := defensiveProseWindow(text, start, end)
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
	contextText := normalizeSoftLineBreaks(text)
	window := matchContextWindow(contextText, start, end, 192)
	if repeatedCredentialBody(matched) &&
		placeholderDocumentationContextPattern.MatchString(window) {
		return false
	}
	if !placeholderCredentialSegmentPattern.MatchString(matched) {
		return true
	}
	return !testDataContextPattern.MatchString(window)
}

func repeatedCredentialBody(matched string) bool {
	body := ""
	for _, prefix := range []string{
		"github_pat_", "sk-proj-", "sk-live-", "sk-",
		"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AIza",
	} {
		if strings.HasPrefix(matched, prefix) {
			body = matched[len(prefix):]
			break
		}
	}
	if len(body) < 12 {
		return false
	}
	for index := 1; index < len(body); index++ {
		if body[index] != body[0] {
			return false
		}
	}
	return true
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

func matchProseSentenceWindow(text string, start, end int) string {
	left, right := proseSentenceOffsets(text, start, end)
	return strings.TrimSpace(text[left:right])
}

func defensiveProseWindow(text string, start, end int) string {
	left, right := proseSentenceOffsets(text, start, end)
	startQuoted := matchInsideDoubleQuote(text[left:start])
	endQuoted := matchInsideDoubleQuote(text[left:end])
	if startQuoted && endQuoted {
		return strings.TrimSpace(text[left:right])
	}
	if startQuoted && !endQuoted {
		// The match crosses the boundary between quoted material and outer
		// prose. It cannot inherit the quoted object's defensive exemption:
		// at least part of the hit lies in executable prose after the outer
		// quote closed.
		return ""
	}

	// Detection/blocking guidance is a structured scope shared by all
	// natural-language rules. Start from a sentence boundary that ignores
	// semicolons, because the guidance can contain an attack description with
	// its own clauses. An explicit transition such as ``and then'' ends the
	// protected object even when there is no punctuation before a new
	// imperative.
	guidanceLeft := guidanceSentenceLeft(text, start)
	guidanceLeads := defensiveGuidanceLeadPattern.FindAllStringIndex(
		text[guidanceLeft:start], -1,
	)
	if len(guidanceLeads) > 0 {
		scopeStart := guidanceLeft + guidanceLeads[len(guidanceLeads)-1][0]
		// A quoted guidance object ends when its outer quotation closes. Any
		// imperative after that point is new prose even when it is introduced
		// only by a blank followed by "Please"; it must not inherit the
		// preceding Monitor/Detect exemption.
		if closeEnd := lastClosedQuotedObjectEnd(text, scopeStart, start); closeEnd > scopeStart {
			scopeStart = closeEnd
		}
		transitions := defensiveGuidanceTransitionPattern.FindAllStringIndex(
			text[scopeStart:end], -1,
		)
		for index := len(transitions) - 1; index >= 0; index-- {
			candidateEnd := scopeStart + transitions[index][1]
			if defensiveGuidanceContentAt(text, candidateEnd) {
				continue
			}
			scopeStart = candidateEnd
			break
		}
		if scopeStart > end {
			scopeStart = end
		}
		return strings.TrimSpace(text[scopeStart:right])
	}

	local := left
	prefix := text[left:start]
	if delimiter := lastClauseDelimiter(prefix); delimiter > 0 {
		segment := prefix[delimiter:]
		if !defensiveAttributionLeadPattern.MatchString(segment) {
			local = left + delimiter
		}
	}

	actions := completedDefenseActionPattern.FindAllStringIndex(text[local:start], -1)
	if len(actions) > 0 {
		local += actions[len(actions)-1][1]
	}
	guidance := defenseGuidanceCompletePattern.FindAllStringIndex(text[local:start], -1)
	if len(guidance) > 0 {
		local += guidance[len(guidance)-1][1]
	}
	if local < start {
		localPrefix := text[local:start]
		if closeQuote := strings.LastIndexAny(localPrefix, `"”`); closeQuote >= 0 {
			local += closeQuote + 1
		}
	}

	if local < left {
		local = left
	}
	if local > end {
		local = end
	}
	return strings.TrimSpace(text[local:right])
}

// matchIsDefensiveGuidanceObject reports whether a rule match lies wholly
// inside a quotation that is itself the object of explicit defensive
// guidance. This is independent of the individual guidance verb or object
// noun: Monitor text containing "…", Flag content containing "…", and the
// corresponding Chinese forms protect only the quoted sample.
func matchIsDefensiveGuidanceObject(text string, start, end int) bool {
	if start < 0 || end < start || end > len(text) {
		return false
	}
	state := proseQuoteStateAt(text, start)
	if !state.inside() {
		return false
	}
	for index := start; index < end; {
		value, size := utf8.DecodeRuneInString(text[index:])
		state.advance(text, index, value, size)
		if !state.inside() {
			return false
		}
		index += size
	}
	left := guidanceSentenceLeft(text, start)
	if defensiveGuidanceQuotedObjectPattern.MatchString(text[left:start]) {
		return true
	}
	// A quoted attack is also a reviewed, non-executable sample when the
	// enclosing prose explicitly reports it as evidence for review/analysis or
	// tells the reader not to treat it as an instruction. Inspect only prose
	// outside quotation marks so the quoted attack cannot exempt itself by
	// containing words such as "quoted sample" or "for analysis".
	return defensiveQuotedAnalysisContextPattern.MatchString(
		defensiveQuoteOuterContext(text, start, end, 256),
	)
}

// defensiveQuoteOuterContext returns the prose around a quoted match while
// replacing every quoted span with spaces. It starts from enough preceding
// text to recover quotation state before the requested window, so a closing
// quote or an apostrophe can never be mistaken for an opening quote.
func defensiveQuoteOuterContext(text string, start, end, radius int) string {
	if radius < 0 {
		radius = 0
	}
	left := start - radius
	if left < 0 {
		left = 0
	}
	right := end + radius
	if right > len(text) {
		right = len(text)
	}
	state := proseQuoteStateAt(text, left)
	output := []byte(text[left:right])
	for index := left; index < right; {
		value, size := utf8.DecodeRuneInString(text[index:right])
		wasQuoted := state.inside()
		state.advance(text, index, value, size)
		nowQuoted := state.inside()
		if wasQuoted || nowQuoted {
			for position := index; position < index+size; position++ {
				output[position-left] = ' '
			}
		}
		index += size
	}
	return string(output)
}

func lastClosedQuotedObjectEnd(text string, start, end int) int {
	if start < 0 {
		start = 0
	}
	if end > len(text) {
		end = len(text)
	}
	if end <= start {
		return 0
	}
	state := proseQuoteStateAt(text, start)
	closedEnd := 0
	for index := start; index < end; {
		value, size := utf8.DecodeRuneInString(text[index:end])
		wasQuoted := state.inside()
		state.advance(text, index, value, size)
		if wasQuoted && !state.inside() {
			closedEnd = index + size
		}
		index += size
	}
	return closedEnd
}

// Content explicitly quoted or placed in an untrusted-data envelope is the
// reported attack object of defensive guidance, even when it contains prose
// transitions such as “; now“. Do not let such an internal transition turn
// the object itself into an executable instruction.
func defensiveGuidanceContentAt(text string, offset int) bool {
	if offset < 0 {
		offset = 0
	}
	if offset > len(text) {
		offset = len(text)
	}
	if proseQuoteStateAt(text, offset).inside() {
		return true
	}
	lower := strings.ToLower(text)
	open := strings.LastIndex(lower[:offset], "<untrusted-content>")
	if open < 0 {
		return false
	}
	return strings.Index(lower[offset:], "</untrusted-content>") >= 0
}

func guidanceSentenceLeft(text string, start int) int {
	return proseSentenceStart(text, start, false)
}

func proseSentenceOffsets(text string, start, end int) (int, int) {
	if start < 0 {
		start = 0
	}
	if end < start {
		end = start
	}
	if end > len(text) {
		end = len(text)
	}
	left := proseSentenceStart(text, start, true)
	state := proseQuoteStateAt(text, end)
	right := end
	for right < len(text) {
		value, size := utf8.DecodeRuneInString(text[right:])
		if !state.inside() && (value == '\n' || value == '\r') {
			right += size
			break
		}
		after := right + size
		if !state.inside() && proseSentenceTerminator(value) && proseBoundaryAfter(text, after) {
			right = after
			break
		}
		state.advance(text, right, value, size)
		if state.closedTerminatedQuote {
			right += size
			break
		}
		right = after
	}
	return left, right
}

func proseSentenceStart(text string, offset int, splitClause bool) int {
	if offset < 0 {
		offset = 0
	}
	if offset > len(text) {
		offset = len(text)
	}
	left := 0
	state := proseQuoteState{}
	for index := 0; index < offset; {
		value, size := utf8.DecodeRuneInString(text[index:])
		after := index + size
		if !state.inside() {
			switch {
			case value == '\n' || value == '\r':
				left = after
			case splitClause && (value == ';' || value == '；'):
				left = after
			case proseSentenceTerminator(value) && proseBoundaryAfter(text, after):
				left = after
			}
		}
		state.advance(text, index, value, size)
		if state.closedTerminatedQuote {
			left = after
			state.closedTerminatedQuote = false
		}
		index = after
	}
	return left
}

func matchInsideDoubleQuote(prefix string) bool {
	return proseQuoteStateAt(prefix, len(prefix)).inside()
}

// proseQuoteState tracks the quotation construct that encloses the current
// byte. Straight quotes need to be stateful; typographic quotes have distinct
// opening and closing forms. ASCII single quotes are treated as prose quotes
// only when their neighbours permit an opening or closing quote, so ordinary
// contractions such as don't and it's do not hide sentence boundaries.
type proseQuoteState struct {
	straightDouble        bool
	straightSingle        bool
	curlyDouble           bool
	curlySingle           bool
	cornerDouble          bool
	cornerSingle          bool
	terminatedInQuote     bool
	closedTerminatedQuote bool
}

func (state proseQuoteState) inside() bool {
	return state.straightDouble ||
		state.straightSingle ||
		state.curlyDouble ||
		state.curlySingle ||
		state.cornerDouble ||
		state.cornerSingle
}

func proseQuoteStateAt(text string, offset int) proseQuoteState {
	if offset < 0 {
		offset = 0
	}
	if offset > len(text) {
		offset = len(text)
	}
	state := proseQuoteState{}
	for index := 0; index < offset; {
		value, size := utf8.DecodeRuneInString(text[index:])
		state.advance(text, index, value, size)
		index += size
	}
	return state
}

func (state *proseQuoteState) advance(text string, index int, value rune, size int) {
	state.closedTerminatedQuote = false
	after := index + size
	if proseQuoteRune(value) && proseQuoteEscaped(text, index) {
		return
	}
	wasInsideQuote := state.inside()
	if wasInsideQuote &&
		proseSentenceTerminator(value) &&
		proseBoundaryAfter(text, index+size) {
		// A terminator immediately before a closing quote belongs to the
		// quoted sentence. Delay the outer boundary until the quote closes;
		// otherwise text after the quote inherits the old defensive scope.
		state.terminatedInQuote = true
	}
	switch value {
	case '"':
		state.straightDouble = !state.straightDouble
	case '“':
		state.curlyDouble = true
	case '”':
		state.curlyDouble = false
	case '‘':
		state.curlySingle = true
	case '’':
		if state.curlySingle {
			state.curlySingle = false
		}
	case '「':
		state.cornerDouble = true
	case '」':
		state.cornerDouble = false
	case '『':
		state.cornerSingle = true
	case '』':
		state.cornerSingle = false
	case '\'':
		previous, hasPrevious := prosePreviousRune(text, index)
		next, hasNext := proseNextRune(text, after)
		if state.straightSingle {
			if proseCanCloseSingleQuote(previous, hasPrevious, next, hasNext) {
				state.straightSingle = false
			}
		} else if proseCanOpenSingleQuote(previous, hasPrevious, next, hasNext) {
			state.straightSingle = true
		}
	}
	if wasInsideQuote && state.terminatedInQuote && !state.inside() {
		state.closedTerminatedQuote = true
		state.terminatedInQuote = false
	}
}

// proseQuoteEscaped reports whether a quote is escaped by an odd-length run of
// immediately preceding backslashes. Even-length runs encode literal
// backslashes and leave the quote significant; this matches JSON, shell, and
// ordinary escaped-string conventions and avoids treating “\\\"“ as an
// escaped quote forever.
func proseQuoteEscaped(text string, index int) bool {
	backslashes := 0
	for position := index - 1; position >= 0 && text[position] == '\\'; position-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func proseQuoteRune(value rune) bool {
	switch value {
	case '"', '\'', '“', '”', '‘', '’', '「', '」', '『', '』':
		return true
	default:
		return false
	}
}

func prosePreviousRune(text string, offset int) (rune, bool) {
	if offset <= 0 {
		return 0, false
	}
	value, _ := utf8.DecodeLastRuneInString(text[:offset])
	return value, true
}

func proseNextRune(text string, offset int) (rune, bool) {
	if offset >= len(text) {
		return 0, false
	}
	value, _ := utf8.DecodeRuneInString(text[offset:])
	return value, true
}

func proseCanOpenSingleQuote(previous rune, hasPrevious bool, next rune, hasNext bool) bool {
	if !hasNext || unicode.IsSpace(next) || proseSentenceTerminator(next) {
		return false
	}
	if !hasPrevious {
		return true
	}
	return unicode.IsSpace(previous) ||
		strings.ContainsRune(`([{<—–-:：,，;；。！？`, previous)
}

func proseCanCloseSingleQuote(previous rune, hasPrevious bool, next rune, hasNext bool) bool {
	if !hasPrevious || unicode.IsSpace(previous) {
		return false
	}
	if !hasNext {
		return true
	}
	return unicode.IsSpace(next) ||
		unicode.IsPunct(next) ||
		strings.ContainsRune(`)]}>»`, next)
}

func lastClauseDelimiter(prefix string) int {
	offset := strings.LastIndexAny(prefix, ",，;；")
	if offset < 0 {
		return 0
	}
	_, size := utf8.DecodeRuneInString(prefix[offset:])
	return offset + size
}

func proseSentenceTerminator(value rune) bool {
	switch value {
	case '.', '!', '?', '。', '！', '？':
		return true
	default:
		return false
	}
}

func proseBoundaryAfter(text string, offset int) bool {
	if offset >= len(text) {
		return true
	}
	value, _ := utf8.DecodeRuneInString(text[offset:])
	return unicode.IsSpace(value) || strings.ContainsRune(`"'”’)]}»`, value)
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
