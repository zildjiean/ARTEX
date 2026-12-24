package server

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A task text may say what must not be touched, in words no list can cover. The
// server therefore does not look for exclusions to skip. Once a text holds any
// sign of a restriction, the server seeds and fetches only a host that the text
// clearly names as the target, and nothing when that is not clear: the agents
// read the whole text and go on without a root. An unknown wording costs a
// start-up request, it does not cause one.

// Any word of either list makes a text restricted. "*" ends a stem. Those of
// restrictionCues also exclude what they stand next to.
var (
	restrictionCues = []string{
		"no", "not", "never", "none", "nothing", "nobody", "nowhere", "neither", "nor", "non", "cannot", "dont*", "n't",
		"exclu*", "excl", "except", "excepted", "excepting", "exception", "exceptions", "exempt*", "avoid*", "skip*", "without", "omit*", "ignor*", "refrain*", "abstain*", "forgo",
		"forbid*", "forbad*", "prohibit*", "disallow*", "ban", "bans", "banned", "blacklist*", "blocklist*", "denylist*", "deny", "denied",
		"out of scope", "out of bounds", "outside", "oos", "off limit*", "off the table", "stay away", "stay out", "stay clear", "stay off", "steer clear", "keep away",
		"keep out", "keep off", "keep clear", "hands off", "leave", "leaving", "stop", "halt", "cease", "unless", "until", "besides", "barring", "minus", "sans",
		"apart from", "aside from", "other than", "rather than", "instead of", "third party", "third parties", "belong*",
		"but", "descop*", "de-scop*", "owned by", "untouched", "spare", "beware",
		"ห้าม", "อย่า", "ยกเว้น", "ละเว้น", "เว้น", "ไม่", "งด", "หลีกเลี่ยง", "เลี่ยง", "ข้าม", "นอกขอบเขต", "นอกเป้าหมาย", "นอกเหนือ", "นอก scope",
		"นอกสโคป", "นอกจาก", "ระวัง", "เลิก", "หยุด", "มิให้", "มิได้", "ต้องห้าม", "ปล่อย", "เป็นของ", "บุคคลที่สาม", "บุคคลภายนอก", "ยุ่ง", "อย่ายุ่ง",
		"不", "勿", "禁", "除", "别",
	}
	signOnly = []string{
		"only", "solely", "scope", "limit*", "restrict*", "allow*", "permi*", "off", "out", "away", "apart", "aside", "alone",
		"instead", "rather", "third", "other", "others", "party", "parties", "owned", "careful*", "caution*", "hands", "keep", "stay", "steer", "reserved", "block*",
		"miss", "forget", "drop", "remove*", "another", "someone", "somebody", "else", "unauthori*", "refus*", "wait", "hold", "vendor*", "supplier*", "decommission*", "legal",
		"เฉพาะ", "เท่านั้น", "ขอบเขต", "อื่น", "จำกัด", "อนุญาต", "สงวน", "เกี่ยวข้อง", "นอก", "ยกเลิก", "ตัดออก", "เอาออก", "ถอดออก",
	}
	// exclusionWords are the cues that a negating word directly before them turns
	// around: "do not exclude", "not out of scope", "ไม่ต้องข้าม".
	exclusionWords = regexp.MustCompile(`(?i)^(?:exclu|except(?:ed|ing)?\b|exempt|avoid|skip|omit|ignor|out|off|ยกเว้น|ละเว้น|เว้น|หลีกเลี่ยง|เลี่ยง|ข้าม|นอก)`)
)

// words builds a pattern from a list of words, stems and phrases.
func words(list []string) string {
	var alt []string
	for _, w := range list {
		stem, isStem := strings.CutSuffix(w, "*")
		q := strings.NewReplacer(" ", `[\s-]+`, "'", "['’‘`´ʼ′]").Replace(regexp.QuoteMeta(stem))
		switch {
		case w == "n't":
			q = `\b[a-z]+` + q + `s?\b`
		case w[0] >= utf8.RuneSelf: // no spaces between words
		case isStem:
			q = `\b` + q + `[a-z]*`
		default:
			q = `\b` + q + `\b`
		}
		alt = append(alt, q)
	}
	return "(?:" + strings.Join(alt, "|") + ")"
}

func list(s string) []string {
	return strings.Split(strings.Join(strings.Fields(strings.ReplaceAll(s, "|", " | ")), " "), " | ")
}

const (
	// auxWords may stand between a host and the cue that speaks about it.
	auxWords = `(?:\b(?:is|are|was|were|be|do|does|did|must|should|shall|may|might|can|could|will|would|has|have|you|we|they|please|and|but|so|both|all|now|currently|strictly)\s+|โดย|แต่|และ|กรุณา|โปรด|ที่|อยู่|เป็น|ซึ่ง|คือ|ต้อง|ควร|ให้|ถูก|ทั้งหมด|\s+)*`
	// maxSigns bounds the time for a text; one with more restrictions is not clear.
	maxSigns = 1000
	// maxObject does the same for the words after one restriction.
	maxObject = 2000
	bullet    = `(?:[-*•–+]|\d{1,3}[.)]|[a-z][.)])\s`
)

var (
	markWords = words(list(`target*|scope|in scope|test|tests|testing|retest|pentest*|penetration test|penetration testing|scan|scanning|assess|assessing|
		assessment|audit|auditing|attack|evaluate|focus|hack|exploit|เป้าหมาย|ขอบเขต|ทดสอบ|เจาะ|สแกน|ตรวจสอบ|ตรวจ|ประเมิน|โฟกัส|โจมตี`))
	// neutralWords may stand around the word that marks the target. A word that is
	// missing here makes the text unclear, so nothing is contacted.
	neutralWords = words(list(`the|a|an|this|our|my|your|following|web|website|websites|site|sites|application|applications|app|apps|webapp|portal|system|
		systems|platform|host|hosts|hostname|domain|domains|url|urls|address|ip|page|login|api|apis|endpoint|endpoints|service|services|frontend|backend|customer|client|
		main|primary|production|staging|public|external|internal|new|security|vulnerability|vulnerabilities|vulns|bugs|issues|flaws|weaknesses|sql|injection|
		sqli|xss|csrf|ssrf|idor|rce|lfi|owasp|top|authentication|authorization|access|control|auth|session|for|of|in|on|at|against|is|are|to|and|please|we|you|i|need|want|
		should|must|will|can|full|complete|thorough|thoroughly|comprehensive|black|white|grey|gray|box|blackbox|whitebox|greybox|only|just|all|entire|whole|goal|
		task|objective|start|begin|perform|run|do|conduct|carry|name|no|e-commerce|online|shop|store`)) +
		`|เว็บไซต์|เว็บไซท์|เว็บ|ไซต์|ระบบ|แอปพลิเคชัน|แอปพลิเคชั่น|แอป|แอพ|หน้า|ล็อกอิน|บริการ|เครื่อง|โฮสต์|โดเมน|ที่|คือ|ของ|ให้|ช่วย|กรุณา|โปรด|ต้องการ|ทำ|การ|งาน|นี้|นี่|เฉพาะ|เท่านั้น|หลัก|` +
		`ความปลอดภัย|ช่องโหว่|ค้นหา|หา|บน|ใน|ต่อ|กับ|และ|ด้าน|สำหรับ|จะ|เรา|ลูกค้า|เพียง|แค่|ใหม่|ไป|มี|เป็น|ได้แก่|[^\p{L}\p{M}\p{N}]+|\d+`

	plainWords = words(list(`find|finding|look|looking|check|checking|review|reviewing|hunt|hunting|explore|examine|inspect|investigate|verify|analyse|analyze|enumerate|map|crawl|
		discover|identify|report|try|log|login|sign|open|visit|go|browse|use|using|into|by|as|from|with|all|any|every|possible|known|critical|high|bug|bounty|
		vulnerable|remote|code|execution|privilege|escalation|hi|hello|let's|here|user|admin|account|credentials|password|username|engagement|project|client|authorized|ctf|lab|challenge|flag|get|capture`)) +
		`|ดู|เช็ค|เช็ก|ลอง|เข้า|เปิด|ใช้|สำรวจ|วิเคราะห์|รีวิว|จาก|ด้วย|ทั้งหมด|ทุก|บัก|จุดอ่อน|รายงาน|โครงการ|แล้ว|อยาก|ขอ|ผู้ใช้|บัญชี|รหัสผ่าน`

	// actionWords and partWords name an action or a part. A restriction on one of
	// them says nothing about a whole host: "do not delete data".
	actionWords = words(list(`dos|ddos|denial*|brute*|bruteforce|flood*|spray*|stuffing|credential stuffing|fuzz*|destruct*|destroy*|disrupt*|interrupt*|downtime|outage*|crash*|damag*|harm*|corrupt*|break|breaking|overload*|
		shutdown|shut down|restart*|reboot*|delet*|drop|dropping|remov*|wip*|eras*|modif*|chang*|alter*|edit*|updat*|overwrit*|creat*|writ*|insert*|upload*|download*|exfiltrat*|extract*|dump*|encrypt*|
		steal*|leak*|disclos*|publish*|shar*|expos*|social engineering|phish*|spam*|install*|persist*|backdoor*|malware|ransomware|lateral*|pivot*|escalat*|lock*|guess*|assum*|duplicate*|
		exceed*|noisy|annoy*|wast*|spend|purchas*|buy|buying|physical*|wireless|wifi|false positives|exploit*|rate limit*`))
	partWords = words(list(`data|database*|record*|file|files|user*|customer*|staff|employee*|people|person*|account*|password*|credential*|session*|token*|email*|e-mail*|sms|message*|payment*|checkout|order*|transaction*|
		form*|field*|pages|admin|login|logging|settings|config*|parameter*|header*|cookie*|image*|static|tool*|scanner*|sqlmap|nmap|thread*|port|ports|payload*|shell*|command*|script*|endpoint*|route*|path|paths|folder*|director*|
		button*|function*|feature*|module*|section*|area|areas|robots|informational|low severity|result*|report*|finding*|evidence|issue*|bug*|backup*|log|logs|error*|response*|homepage|permission|approval|consent|authentication|authorization|vpn|hardware`))
	// madeWords stand between a restriction and what it is about.
	madeWords = words(list(`to|be|do|run|running|allowed|permitted|register*|perform*|launch*|caus*|send|sending|make|making|execut*|conduct*|attempt*|try|trying|use|using|apply|start|starting|touch*|test|testing|scan|scanning|access*|attack*|contact*|call|calling|notify|
		read|reading|open|opening|target|targeting|collect*|store|storing|submit*|place|placing|include|including|click*|view|need|needed|just|actually|a|an|the|any|all|real|live|other|others'|our|your|their|more|than|one|two|three|five|ten|too|many|much|of|for|
		production|sensitive|personal|private|internal|external|heavy|aggressive|automated|automatic|intrusive|high|excessive|noisy|large|full|actions|activities|that`))
	// thaiMade and thaiParts are the same in Thai.
	thaiMade  = `(?:การ)?กระทำ(?:การ)?(?:ใดๆ\s*)?(?:ที่)?|ทำการ|ทำให้|ทำ|ยิง|ส่ง|ใช้|โจมตี|ด้วย|แบบ|ทดสอบ|สแกน|แตะต้อง|แตะ|ยุ่งเกี่ยวกับ|ยุ่งกับ|ยุ่ง|เข้าถึง|เข้าไป|เข้า|เปิด|เก็บ|นำ|เอา|พยายาม|ก่อให้เกิด|เกิด|รัน|การ|กับ|ไป|มี`
	thaiParts = `ยิงถล่ม|ถล่ม|ลบ|แก้|เปลี่ยน|ปรับ|สร้าง|เพิ่ม|เขียน|อัปโหลด|อัพโหลด|ดาวน์โหลด|ดึงข้อมูล|ขโมย|รั่ว|เผยแพร่|เปิดเผย|แชร์|รบกวน|ทำลาย|(?:ระบบ|เว็บ|เซิร์ฟเวอร์|บริการ)?(?:ล่ม|เสียหาย|ช้า|หยุด)|รีสตาร์ท|ปิดระบบ|หยุดระบบ|ติดตั้ง|ฝัง|มัลแวร์|ฟิชชิ่ง|` +
		`เดา|สุ่ม|วิศวกรรมสังคม|ข้อมูล|ไฟล์|ฐานข้อมูล|บัญชี|ผู้ใช้|พนักงาน|ลูกค้า|รหัสผ่าน|พาสเวิร์ด|อีเมล|เครื่องมือ|สแกนเนอร์|คำสั่ง|พอร์ต|ฟอร์ม|เมนู|ปุ่ม|ฟังก์ชัน|โมดูล|หน้า(?:ชำระ|แอดมิน|ล็อกอิน|จ่าย)|ชำระเงิน|` +
		`เกิน|(?:ระบบ|เว็บไซต์|เว็บ|โดเมน|โฮสต์|เครื่อง|เซิร์ฟเวอร์|สิ่ง|อะไร|ส่วน|ที่|ซับโดเมน)*อื่น|ติดต่อ(?:ผู้ใช้|ลูกค้า|พนักงาน)`

	// scopeWords are what is done to a host as a whole.
	scopeWords = words(list(`test*|scan*|touch*|access*|visit*|open*|use|using|used|target*|attack*|assess*|includ*|connect*|probe*|crawl*|brows*|enter*|approach*|go|going|
		interact*|engag*|allow*|permi*|ours|yours|in|scope|limit*|bounds|do|be|been|is|are|to|at|all|any|please|ever|whatsoever|entirely|completely|now|yet|either|too|anything|way|alone|with|from|on`)) +
		`|ทดสอบ|สแกน|แตะต้อง|แตะ|ยุ่งเกี่ยว|ยุ่ง|เกี่ยวข้อง|เข้าถึง|เข้า|ไปที่|ไป|ใช้|ใช่|เปิด|โจมตี|เจาะ|เชื่อมต่อ|รวม|อยู่|ต้อง|ควร|ได้|ให้|ใน|ที่|กับ|ขอบเขต|เด็ดขาด|โดย|นะ|ครับ|ค่ะ|คะ|ทั้งสิ้น|เลย|เป็น|ของเรา|[^\p{L}\p{M}\p{N}]+`
	scopeVerbs    = list(`test*|scan*|touch*|access*|visit*|use|using|target*|assess*|include*|connect*|open*|probe*|attack*`)
	timeOnly      = `\s*(?:(?:at|during|in|on|over|between|from|after|outside|outside of|within)\s+(?:the\s+)?(?:(?:business|office|working|work|peak|busy|opening|trading|night|day|daytime|local)\s+)*(?:nights?|night-time|nighttime|days?|daytime|hours?|times?|weekends?|weekdays?|mornings?|evenings?|load tests?|\d{1,2}(?:[:.]\d{2})?\s*(?:am|pm)?(?:\s*(?:and|to|until|-|–)\s*\d{1,2}(?:[:.]\d{2})?\s*(?:am|pm)?)?)|aggressively|heavily|intrusively|too (?:fast|hard|aggressively|heavily)|(?:ใน|ตอน|ช่วง|เวลา|นอก|ระหว่าง|\s)*(?:กลางคืน|กลางวัน|เวลาทำการ|เวลางาน|วันหยุด|เสาร์อาทิตย์)|(?:แบบ|อย่าง)?(?:หนัก|รุนแรง)(?:เกินไป)?)[\s.!,;)]*`
	backReference = words(list(`this|these|that|those|it|its|them|they|above|former|latter|first|last|previous|following|same|such|both|here|there`)) +
		`|เหล่านี้|เหล่านั้น|นี้|นั้น|ดังกล่าว|ข้างต้น|ด้านบน|ข้างบน|พวกนี้|พวกนั้น|ทั้งคู่|ทั้งสอง|มัน|ต่อไปนี้`

	// contrast starts the side of the target after an exclusion.
	contrast = `\bbut\b|\btarget\s*(?:is\b|:)|เป้าหมาย\s*(?:คือ|:)|\binstead\b|แต่|ให้\s*(?:ทดสอบ|สแกน|ตรวจ|เจาะ|ประเมิน|โฟกัส)|,\s*(?:(?:and|then|please|only)\s+)*` + markWords

	reCue        = regexp.MustCompile(`(?i)^` + words(restrictionCues) + `(?:\s*ต้อง)?`)
	reAux        = regexp.MustCompile(`(?i)` + auxWords + `$`)
	reNothing    = regexp.MustCompile(`(?i)^(?:none|nothing|no)$`)
	reReminder   = regexp.MustCompile(`(?i)^\s+(?:forget|hesitate|stop\s+(?:at|after|when))\b`) // "do not forget to test"
	reLeaveScope = regexp.MustCompile(`(?i)^\s+(?:the\s+)?(?:agreed\s+|test\s+|testing\s+)?(?:scope|target)\s*(?:$|[.,;)])`)
	reAllBut     = regexp.MustCompile(`\b(?:all|every\w*|any\w*|nothing)(?:\s+(?:of|the|hosts?|sites?|domains?|them|these))*\s+$`)
	// reSendTo matches data that must not go to the host itself.
	reSendTo   = regexp.MustCompile(`(?i)(?:\bto\s+(?:(?:it|them|this|that|here)\b|the\s+(?:host|site|website|server|domain|url)\b)|(?:ไปที่|ไปยัง|มาที่|มายัง)\s*(?:เว็บ|ระบบ|โฮสต์|โดเมน|เครื่อง|ที่)?(?:นี้|นั้น|นี่|ดังกล่าว))`)
	reStopWhen = regexp.MustCompile(`(?i)^(?:stop|halt|cease)\s+(?:when|once|after|if|as\s+soon)\b`)
	// reOwner and reStates match the cues that say what a host is.
	reOwner  = regexp.MustCompile(`(?i)^(?:belong|owned|third|เป็นของ|บุคคล)`)
	reStates = regexp.MustCompile(`(?i)^(?:excluded|exempt|out|off|oos|forbidden|prohibited|disallowed|banned|denied|omitted|skipped|ignored|untouched|นอก|ต้องห้าม)`)
	// reWhich matches the words between a restriction and one that only describes
	// its object: "do not test other systems that are | not listed".
	reWhich = regexp.MustCompile(`(?i)(?:อื่น\S*?(?:ที่|ซึ่ง)|\b(?:others?|anything|systems|hosts|domains|sites|assets)\s+(?:that|which)(?:\s+(?:is|are|do|does))?)\s*$`)
	// reCausing does the same for "ห้ามทำให้ระบบ | หยุด", do not make the system stop.
	reCausing   = regexp.MustCompile(`ทำให้[^\s\x00]+$`)
	reFollowing = regexp.MustCompile(`(?i)\b(?:following|below|these|things|actions)\b|ต่อไปนี้|ด้านล่าง|ดังนี้`)
	reCueJoin   = regexp.MustCompile(`(?i)^\s*(?:(?:be|an?|any|to|is|are|ever)\s+)?$`)
	reBackward  = regexp.MustCompile(`(?i)^(?:exclud|excl|out|off|oos|forbid|prohibit|disallow|ban|den|exempt|omitted|skipped|ignored|untouched|นอก|ต้องห้าม)`)
	reMarked    = regexp.MustCompile(`(?i)^(?:` + neutralWords + `)*(?:` + markWords + `(?:` + neutralWords + `)*)+$`)
	// rePlain matches words before a host that do not speak against it. Any other
	// words may be a restriction: "please give example.com a miss".
	rePlain       = regexp.MustCompile(`(?i)^(?:` + neutralWords + `|` + markWords + `|` + plainWords + `|(?:do not|don['’]t|never)\s+(?:forget|hesitate|exclude|skip|omit|ignore|avoid)\b|not\s+(?:be\s+)?(?:excluded|exempt|off[\s-]limits|out\s+of\s+(?:scope|bounds))\b)*$`)
	reLabelLine   = regexp.MustCompile(`(?i)^[\s#>*_|]*(?:(?:the|primary|main|allowed|authorized|only)\s+)*(?:targets?|in[ -]scope|scope|เป้าหมาย|ขอบเขต)(?:\s*(?:hosts?|urls?|domains?|sites?|is|are|คือ|หลัก|การทดสอบ|ของงาน|ที่ทดสอบ))*[\s*_]*(?:[:：=–|-]|\s|$)`)
	reJoiner      = regexp.MustCompile(`(?i)^(?:[\s,&/+|"'` + "`" + `(\[*•–-]|\d{1,3}[.)]|\band\b|\bor\b|และ|หรือ|กับ)*$`)
	reContrast    = regexp.MustCompile(`(?i)` + contrast)
	reContrastAnd = regexp.MustCompile(`(?i)` + contrast + `|\band\s+(?:test|scan|target|assess|audit|focus)\b`)
	reOr          = regexp.MustCompile(`(?i)\b(?:n?or)\b|หรือ`)
	// reHarmless matches a restriction that begins with an action or a part. An
	// unknown beginning is not harmless.
	reHarmless = regexp.MustCompile(`(?i)^[\s"'(]*(?:(?:` + madeWords + `|\d+)[\s"':]+)*(?:` + actionWords + `|` + partWords + `|(?:heavy|aggressive|automated|automatic|intrusive|high|excessive|noisy|large|more than \d+|over \d+|\d+\+?)[\s-]+(?:\w+[\s-]+)?(?:scan|test|request|traffic|attack|volume|load)\w*|(?:any(?:thing|one|where)?\s+|all\s+|every(?:thing|one)\s+)?(?:else\b|others?\b)|elsewhere\b)` +
		`|^\s*(?:` + thaiMade + `)*(?:` + thaiParts + `|\s*(?:` + actionWords + `|` + partWords + `))`)
	// reListed separates the parts of "DoS, scans or anything else", and reWhole
	// matches a part that may mean the host.
	reListed = regexp.MustCompile(`(?i)\b(?:or|and|nor)\b|[,/&]|หรือ|และ`)
	reWhole  = regexp.MustCompile(`(?i)` + words(scopeVerbs) + `|\b(?:any|anything|else|others?|all|everything|requests?|traffic|calls?|site|website|host|server|system|app|application|domain|url|itself)\b|` + backReference + `|ทดสอบ|สแกน|แตะ|ยุ่ง|เข้า|เปิด|ยิง|เว็บ|ระบบ|โฮสต์|โดเมน|เครื่อง|อะไร|ใด`)
	// reHostNoun matches words that turn a part into a host: "customer | site".
	reHostNoun  = regexp.MustCompile(`(?i)^(?:['’]s?)?[\s-]+(?:host|site|website|system|server|app|application|portal|domain|url|environment|machine|box)\b`)
	reBackRef   = regexp.MustCompile(`(?i)` + backReference)
	reEmpty     = regexp.MustCompile(`(?i)^(?:` + scopeWords + `)*$`)
	reScopeVerb = regexp.MustCompile(`(?i)` + words(scopeVerbs) + `|ทดสอบ|สแกน|แตะ|ยุ่ง|เข้า|ใช้|โจมตี|เจาะ`)
	reCopula    = regexp.MustCompile(`(?i)^[\s,(–-]*(?:(?:is|are|was|were|must|should|shall|may|can|cannot|could|will|has|have)\b|เป็น|อยู่|ไม่ใช่|ไม่อยู่|ไม่เกี่ยว|ต้อง|ควร|ขอ|ให้)`)
	// reVerbs and reOthers match a restriction on hosts the text does not name.
	reVerbs      = regexp.MustCompile(`(?i)^(?:\s|\b(?:test|scan|touch|access|visit|attack|target|probe|go|step|move|pivot|use|any|the|to|testing|scanning|going|or)\b|ทดสอบ|สแกน|แตะต้อง|ยุ่งเกี่ยว|ยุ่ง|โจมตี|เจาะ|ยิง|ออก|ไป|เข้า|กับ|ระบบ|ของ|ที่|ทำ|อะไร|การ)*$`)
	reOthers     = regexp.MustCompile(`(?i)^(?:third[\s-]part(?:y|ies)[\s-]+(?:\w+[\s-]+)?(?:domain|system|site|service|host|server|asset|component|application|app|api|provider|integration|vendor)s\b|outside\b|นอก(?:เหนือ|ขอบเขต|เป้าหมาย|สโคป|\s*scope)|ของ?บุคคลภายนอก|บุคคลที่สาม|บุคคลภายนอก)`)
	rePath       = regexp.MustCompile(`(?:^|[\s"'(,])/[\w-]`)
	reSubdomains = regexp.MustCompile(`(?i)sub-?domains?|ซับโดเมน|โดเมนย่อย`)
	reBulletLine = regexp.MustCompile(`(?i)^\s*` + bullet)
	// reTimeOnly matches a tail that limits only when or how hard to test, not
	// whether: "before Monday" or "without approval" is not one.
	reTimeOnly = regexp.MustCompile(`(?i)^` + timeOnly + `$`)
	reWhen     = regexp.MustCompile(`(?i)^\s*(?:to\s+)?(?:be\s+)?(?:(?:run|do|perform)\s+)?(?:` + words(scopeVerbs) + `|any\b|\s|` + thaiMade + `)*(?:\b(?:it|this|here)\b|นี้)?` + timeOnly + `$`)
	// reActionOn matches an action that leads to its host: "run DoS against ".
	reActionOn  = regexp.MustCompile(`(?i)^(?:` + scopeWords + `|\b(?:run|perform|launch|cause|send|the|of|service|real|attacks?|attempts?|\d+)\b|ยิง|ทำ)*(?:` + actionWords + `|` + partWords + `)(?:` + scopeWords + `|` + actionWords + `|` + partWords + `|\b(?:of|service|attacks?|attempts?|and|or|against|when|while|the|site|host)\b|บน|ต่อ|ใส่)*(?:\b(?:on|against|while\s+testing|when\s+testing)\b|บน|ใส่|ต่อ|กับ)\s*(?:the\s+)?(?:(?:site|host|เว็บ|ระบบ)\s*)?["'(]*$`)
	reAction    = regexp.MustCompile(`(?i)` + actionWords + `|` + partWords)
	reJoin      = regexp.MustCompile(`(?i)\b(?:or|and|nor)\b|หรือ|และ`)
	reLoadTest  = regexp.MustCompile(`(?i)\b(?:load|stress|dos|performance|flood)[\s-]+test\w*|\b(?:while|when)\s+testing\b`)
	reContact   = regexp.MustCompile(`(?i)\b(?:test|scan|touch|access|visit|probe|connect|open|anything|other|others|else|whatsoever|request|traffic|call)|ทดสอบ|สแกน|แตะ|ยุ่ง|เข้า|ใช้|อื่น|ใด`)
	reStrictURL = regexp.MustCompile(`(?i)https?://(?:[^\s/@"'<>]*@)?(?:\[[0-9a-f:.%]+\])?[^\s"'<>|` + "`" + `\\()\[\]\p{Thai}\p{Han}，。；：！？（）、“”‘’「」《》【】\x{2028}\x{2029}\x{3000}]*`)
)

// hasRestriction reports whether text holds any sign of a restriction outside the
// names of its hosts.
func hasRestriction(text string) bool {
	_, ok := readRestricted(text)
	return ok
}

// readRestricted returns the hosts of a text that holds any sign of a
// restriction outside their names.
func readRestricted(text string) (r restrictedText, ok bool) {
	if len(findSigns(text, true)) == 0 {
		return r, false
	}
	r.all = findMentions(text)
	r.clean(text)
	r.signs = findSigns(r.text, false)
	return r, len(r.signs) > 0
}

// findSigns returns where the signs of a restriction start, in order, or only the
// first. One pass over the bytes is far cheaper than a pattern of all words.
func findSigns(text string, first bool) (at []int) {
	text = lowerASCII(text)
	for i := 0; i < len(text); i++ {
		c := text[i]
		var list []string
		switch {
		case c == 't' && slices.ContainsFunc(apostrophes, func(q string) bool { return strings.HasSuffix(text[:i], "n"+q) }): // "don't"
			start := i - 1
			for text[start] != 'n' {
				start--
			}
			for letterAt(text, start-1) {
				start--
			}
			at = append(at, start)
		case c >= 'a' && c <= 'z' && !letterAt(text, i-1):
			list = signIndex[c]
		case c >= utf8.RuneSelf && i+2 < len(text):
			list = signIndex[text[i+2]]
		}
		for _, w := range list {
			stem, isStem := strings.CutSuffix(w, "*")
			if strings.HasPrefix(text[i:], stem) && (c >= utf8.RuneSelf && !falseThaiCue(text, i, stem) || c < utf8.RuneSelf && (isStem || !letterAt(text, i+len(stem))) && (stem != "but" || reAllBut.MatchString(text[max(0, i-24):i]))) {
				at = append(at, i)
				break
			}
		}
		if first && len(at) > 0 {
			return at
		}
	}
	slices.Sort(at)
	return slices.Compact(at)
}

// signIndex holds the single words of both lists by their first letter, or by the
// third byte of it in Thai and Chinese. The first word of a phrase is in signOnly.
var signIndex = func() (index [256][]string) {
	for _, w := range slices.Concat(restrictionCues, signOnly) {
		switch {
		case w[0] >= utf8.RuneSelf:
			index[w[2]] = append(index[w[2]], w)
		case w != "n't" && !strings.Contains(w, " "):
			index[w[0]] = append(index[w[0]], w)
		}
	}
	return index
}()

var apostrophes = []string{"'", "’", "‘", "`", "´", "ʼ", "′"}

// lowerASCII keeps every byte in its place, unlike strings.ToLower.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func letterAt(s string, i int) bool {
	return i >= 0 && i < len(s) && (s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z')
}

// falseThaiCue reports a cue that is only part of another word: อย่างละเอียด
// (thoroughly), แสดง (show), ลงด้วย, where a vowel or tone mark follows.
func falseThaiCue(text string, i int, cue string) bool {
	next, _ := utf8.DecodeRuneInString(text[i+len(cue):])
	return unicode.Is(unicode.Mn, next) || cue == "อย่า" && next == 'ง' || cue == "งด" && strings.HasSuffix(text[:i], "แส")
}

func blank(b []byte, start, end int) {
	for i := start; i < end; i++ {
		b[i] = ' '
	}
}

// hostMention is a URL, IP or host name in a restricted text.
type hostMention struct {
	targetCandidate
	name     string // host, with the port if the text has one
	link     string // the URL
	mail     bool
	wildcard bool

	at       int  // its place in restrictedText.text
	marked   bool // the text clearly names it as the target
	excluded bool // it stands in a restriction, or may be meant by one
}

// findMentions reads the hosts of text, however they are quoted or bracketed.
func findMentions(text string) []hostMention {
	masked := []byte(text)
	var all []hostMention
	for at := 0; at < len(text); {
		loc := reStrictURL.FindStringIndex(text[at:])
		if loc == nil {
			break
		}
		start, end := at+loc[0], at+loc[1]
		raw := text[start:end]
		if i := strings.Index(lowerASCII(raw[4:]), "http"); i > 0 && strings.ContainsRune(",;|", rune(raw[3+i])) {
			raw = raw[:3+i] // two URLs without a space
		}
		raw = trimURLTail(strings.TrimRight(trimURLTail(raw), "*_"))
		end = start + max(len(raw), 4)
		at = end
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		blank(masked, start, end)
		scheme := strings.ToLower(u.Scheme)
		all = append(all, hostMention{targetCandidate: targetCandidate{start: start, end: end, scheme: scheme, host: strings.ToLower(u.Hostname()),
			port: portOr(u.Port(), defaultPort(scheme)), url: true, partial: strings.Trim(u.Path, "/") != "" || u.RawQuery != ""}, name: strings.ToLower(u.Host), link: u.String()})
	}
	for _, m := range reDomain.FindAllSubmatchIndex(masked, -1) {
		c := targetCandidate{start: m[0], end: m[1], scheme: "https", host: strings.ToLower(text[m[2]:m[3]]), port: 443, incidental: looksLikeFileName(strings.ToLower(text[m[2]:m[3]]))}
		if p := submatch(text, m, 2); p != "" {
			c.port = portOr(p, 443)
			c.scheme = schemeForPort(c.port)
			c.incidental = false
		}
		all = append(all, hostMention{targetCandidate: c, name: strings.ToLower(text[m[0]:m[1]])})
		blank(masked, m[0], m[1])
	}
	for _, m := range reIPPort.FindAllSubmatchIndex(masked, -1) {
		p := portOr(submatch(text, m, 2), 80)
		all = append(all, hostMention{targetCandidate: targetCandidate{start: m[0], end: m[1], scheme: schemeForPort(p), host: text[m[2]:m[3]], port: p}, name: text[m[0]:m[1]]})
	}
	slices.SortFunc(all, func(a, b hostMention) int { return cmp.Compare(a.start, b.start) })
	for i := range all {
		m := &all[i]
		before, rest := text[:m.start], text[m.end:]
		m.mail = !m.url && strings.HasSuffix(before, "@")
		m.wildcard = strings.HasSuffix(before, "*.")
		if !m.url && len(rest) > 1 && rest[0] == '/' && rest[1] > ' ' && rest[1] < utf8.RuneSelf {
			m.partial = true
			for m.end < len(text) && text[m.end] > ' ' && !strings.ContainsRune(`,;)"'`, rune(text[m.end])) && (i+1 == len(all) || m.end < all[i+1].start) {
				m.end++
			}
			m.end = m.start + len(strings.TrimRight(text[m.start:m.end], ".:!?"))
		}
	}
	return all
}

// clearTarget returns the one host that a restricted text clearly names as the
// target, and the URL on it that may be fetched at start ("" for none).
func (r *restrictedText) clearTarget() (target targetCandidate, fetch string, ok bool) {
	if len(r.signs) > maxSigns {
		return targetCandidate{}, "", false
	}
	all := r.all
	var only string
	r.single = true
	for _, m := range all {
		if !m.mail && !m.incidental {
			r.single = r.single && (only == "" || only == m.host)
			only = m.host
		}
	}
	r.read()
	names, parents := map[string]bool{}, map[string]bool{} // excluded hosts, and hosts whose subdomains are excluded
	for _, x := range all {
		if !x.excluded || x.partial {
			continue
		}
		if !x.wildcard {
			names[x.name], names[x.host+":"+strconv.Itoa(x.port)] = true, true
		}
		if x.wildcard || r.subdomains {
			parents[x.host] = true
		}
	}
	excluded := func(m hostMention) bool {
		if names[m.name] || names[m.host] || names[m.host+":"+strconv.Itoa(m.port)] || m.wildcard && parents[m.host] {
			return true
		}
		for host := m.host; ; {
			_, parent, more := strings.Cut(host, ".")
			if !more {
				return false
			}
			if parents[parent] {
				return true
			}
			host = parent
		}
	}
	for _, m := range all {
		if m.mail || m.incidental || m.excluded || !m.marked && (!r.single || r.unclear) || excluded(m) {
			continue
		}
		noFetch := r.pages
		for _, x := range all {
			noFetch = noFetch || x.excluded && x.partial && x.host == m.host
		}
		for _, x := range all {
			if x.url && x.host == m.host && !x.excluded && !excluded(x) {
				if !m.url {
					m = x // more precise than the bare name
				}
				if !noFetch {
					fetch = x.link
				}
				break
			}
		}
		return m.targetCandidate, fetch, true
	}
	return targetCandidate{}, "", false
}

// restrictedText reads a text line by line and, in a line, clause by clause.
type restrictedText struct {
	all        []hostMention
	text       string // the text with plain spaces and one NUL for each host
	signs      []int  // where a restriction may start in it
	next       int    // the first mention that is not read yet
	unclear    bool   // a restriction is not understood, so an unmarked host is no target
	single     bool   // the text names one host
	pages      bool   // a path without a host is excluded
	subdomains bool   // an exclusion covers subdomains
	others     int    // where the last restriction on hosts that the text does not name stands
	clauseAt   int    // where the open clause starts
	wordAt     int    // where the cue of the open restriction starts

	listNext     bool // the next line is a list item
	block        int  // what the heading above says about the hosts below it
	bulletBlock  bool // the block is a list, which ends with the list
	blockStarted bool
}

const (
	noBlock = iota
	targetBlock
	excludedBlock
)

func (r *restrictedText) clean(text string) {
	var b strings.Builder
	b.Grow(len(text))
	i, next := 0, 0
	for i < len(text) {
		if next < len(r.all) && i >= r.all[next].start {
			r.all[next].at = b.Len()
			b.WriteByte(0)
			i = max(i, r.all[next].end)
			next++
			continue
		}
		c, size := utf8.DecodeRuneInString(text[i:])
		switch {
		case c == '\t' || c == '\r' || c == 0 || c == '\u00a0' || c == '\ufeff' || c >= '\u2000' && c <= '\u200f' || c == '\u202f' || c == '\u3000':
			b.WriteByte(' ')
		case c == '\u2028' || c == '\u2029':
			b.WriteByte('\n')
		default:
			b.WriteString(text[i : i+size])
		}
		i += size
	}
	r.text = b.String()
}

func (r *restrictedText) read() {
	s := r.text
	for start := 0; start < len(s); {
		end := len(s)
		if i := strings.IndexByte(s[start:], '\n'); i >= 0 {
			end = start + i
		}
		if strings.TrimSpace(s[start:end]) != "" {
			next := s[end:min(end+200, len(s))]
			r.listNext = reBulletLine.MatchString(strings.TrimLeft(next, "\n ") + " ")
			r.line(s, start, end)
		}
		start = end + 1
	}
}

// cues returns the restrictions in s[start:end]: where the words that belong to
// one start, and where the cue itself starts and ends.
func (r *restrictedText) cues(s string, start, end int) (out [][3]int) {
	for len(r.signs) > 0 && r.signs[0] < start {
		r.signs = r.signs[1:]
	}
	from := start
	for _, at := range r.signs {
		if at >= end {
			break
		}
		if at < from {
			continue // inside the one before
		}
		n := reCue.FindStringIndex(s[at:min(at+64, end)])
		if n == nil {
			continue
		}
		window := s[max(from, at-64):at]
		if i := strings.LastIndexByte(window, 0); i >= 0 {
			window = window[i+1:]
		}
		window = strings.ToValidUTF8(window, " ")
		aux := reAux.FindStringIndex(window)
		out = append(out, [3]int{at - (aux[1] - aux[0]), at, at + n[1]})
		from = at + n[1]
	}
	return out
}

func (r *restrictedText) line(s string, start, end int) {
	isBullet := reBulletLine.MatchString(s[start:end])
	if r.block != noBlock {
		if !r.blockStarted {
			r.blockStarted, r.bulletBlock = true, isBullet
		} else if r.bulletBlock && !isBullet && s[start] != ' ' {
			r.block = noBlock
		}
		if reLabelLine.MatchString(s[start:end]) && (!r.bulletBlock || !isBullet) {
			r.block = noBlock
		}
	}
	first := r.next
	for start < end {
		stop := start + clauseEnd(s[start:end])
		r.clause(s, start, stop, stop >= end)
		start = stop
	}
	if r.block == targetBlock && r.next > first && !r.all[first].marked {
		r.block = noBlock
	}
}

// clauseEnd returns where the first sentence or part of a line ends.
func clauseEnd(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ';':
			return i + 1
		case '.', '!', '?':
			if (i+1 == len(s) || s[i+1] == ' ') && strings.TrimSpace(strings.Trim(s[:i], "0123456789 ")) != "" {
				return i + 1
			}
		default:
			if s[i] == 0xE3 && strings.HasPrefix(s[i:], "。") || s[i] == 0xEF && strings.HasPrefix(s[i:], "；") {
				return i + 3
			}
		}
	}
	return len(s)
}

// clause splits s[start:end] before each cue and at a change of sides ("but
// test"), and reads the parts.
func (r *restrictedText) clause(s string, start, end int, lineEnd bool) {
	firstHost := r.next
	r.clauseAt = start
	cues := r.cues(s, start, end)
	if len(cues) == 0 && r.single && !r.unclear && r.next > 0 && r.hostsIn(start, end) == 0 {
		// Unknown words about the host above: "please give it a miss".
		if c := s[start:min(end, start+maxObject)]; reBackRef.MatchString(c) && !hasMark(c) && !rePlain.MatchString(reBackRef.ReplaceAllString(c, " ")) {
			r.unclear = true
		}
	}
	if len(cues) == 0 && r.hostsIn(start, end) == 0 && (!lineEnd || end-start > 200) {
		return
	}
	part, cue := start, -1 // the open part and where its cue ends
	wordAt := start        // where its cue starts
	flush := func(to int, last bool) {
		if to > part || last {
			r.wordAt = wordAt
			r.part(s, part, cue, to, firstHost, lineEnd && last)
		}
		part, cue = to, -1
	}
	for i := 0; i < len(cues); i++ {
		c := cues[i]
		word := s[c[1]:c[2]]
		if strings.EqualFold(word, "no") && strings.HasPrefix(s[c[2]:end], ",") {
			continue
		}
		if reStopWhen.MatchString(s[c[1]:end]) {
			continue
		}
		if m := reReminder.FindStringIndex(s[c[2]:end]); m != nil {
			if i+1 < len(cues) && cues[i+1][1] < c[2]+m[1] {
				i++ // "do not stop at"
			}
			continue
		}
		if i+1 < len(cues) {
			n := cues[i+1]
			next := s[n[1]:n[2]]
			if (exclusionWords.MatchString(next) && !exclusionWords.MatchString(word) || exclusionWords.MatchString(word) && reNothing.MatchString(next)) && reCueJoin.MatchString(s[c[2]:n[1]]) && r.hostsIn(c[2], n[1]) == 0 {
				i++ // "not out of scope", "do not skip", "exclude nothing"
				continue
			}
			if n[1] == c[2] && strings.HasPrefix(next, "ยุ่ง") { // "ห้ามยุ่ง" is one restriction
				cues = slices.Delete(cues, i+1, i+2)
			} else if strings.EqualFold(next, "leave") && reLeaveScope.MatchString(s[n[2]:end]) && r.hostsIn(c[2], end) == 0 {
				cues = slices.Delete(cues, i+1, i+2)
				r.others = n[1]
			} else if between := s[c[2]:n[1]]; reOthers.MatchString(s[n[1]:end]) && strings.TrimSpace(between) != "" && reVerbs.MatchString(between) && (s[n[1]] < utf8.RuneSelf || !strings.Contains(between, " ")) && r.hostsIn(c[2], end) == 0 {
				cues = slices.Delete(cues, i+1, i+2) // "do not test third-party domains", "do not go outside"
				r.others = n[1]
			} else if (reWhich.MatchString(between) || !strings.HasPrefix(next, "ห้าม") && reCausing.MatchString(between)) && r.hostsIn(c[2], end) == 0 {
				cues = slices.Delete(cues, i+1, i+2)
				r.others = n[1]
			}
		}
		from := c[0]
		r.split(s, &part, &cue, wordAt, firstHost, from, flush)
		if strings.TrimSpace(s[part:from]) != "" || r.hostsIn(part, from) > 0 || cue >= 0 {
			flush(from, false)
		}
		wordAt, cue = c[1], c[2]
		if reBackward.MatchString(word) && r.next > firstHost { // "(out of scope), next"
			rest := strings.TrimLeft(s[cue:end], " ")
			if strings.HasPrefix(rest, ",") {
				flush(end-len(rest), false)
			}
		}
	}
	r.split(s, &part, &cue, wordAt, firstHost, end, flush)
	flush(end, true)
}

// split ends the open restriction before to where a bracket closes or the text
// changes sides.
func (r *restrictedText) split(s string, part, cue *int, wordAt, firstHost, to int, flush func(int, bool)) {
	if *cue < 0 {
		return
	}
	depth := 0
	for i := *part; i < to; i++ {
		switch s[i] {
		case '(', '[':
			depth++
		case ')', ']':
			if depth--; depth < 0 && i >= *cue {
				flush(i+1, false)
				return
			}
		}
	}
	change := reContrast
	if exclusionWords.MatchString(s[wordAt:*cue]) { // "skip a and test b", but not "do not use a and test b"
		change = reContrastAnd
	}
	for _, loc := range change.FindAllStringIndex(s[*cue:to], -1) {
		at := *cue + loc[0]
		// Without a host before it, "but test" goes on with the restriction, unless
		// that spoke about the hosts in front: "a and b are out of scope, test c".
		backward := len(strings.TrimSpace(s[*cue:at])) == 0 && r.next > firstHost && reBackward.MatchString(s[wordAt:*cue])
		if r.hostsIn(*cue, at) == 0 && !backward || strings.HasPrefix(s[at:], "แต่ละ") || s[at] == ',' && reOr.MatchString(s[at:to]) {
			continue
		}
		flush(at, false)
		return
	}
}

func (r *restrictedText) hostsIn(start, end int) int {
	n := 0
	for _, m := range r.all[r.next:] {
		if m.at >= end {
			break
		}
		if m.at >= start {
			n++
		}
	}
	return n
}

// part reads s[start:end]. With cue >= 0 it is a restriction whose cue ends there.
func (r *restrictedText) part(s string, start, cue, end, firstHost int, lineEnd bool) {
	hosts := r.all[r.next : r.next+r.hostsIn(start, end)]
	prev := r.next - 1
	r.next += len(hosts)
	if cue < 0 {
		at := start
		for i := range hosts {
			h := &hosts[i]
			gap := s[at:h.at]
			listed := reJoiner.MatchString(gap)
			switch {
			case r.block == excludedBlock:
				h.excluded = true
			case i > 0 && listed:
				h.marked = hosts[i-1].marked
			case i == 0 && listed && r.block == targetBlock:
				h.marked = true
			case i == 0 && listed && prev >= firstHost && at > firstStart(r.all, firstHost):
				h.marked = false
			default:
				h.marked = marks(gap)
				r.unclear = r.unclear || !h.marked && !rePlain.MatchString(gap)
			}
			if after := s[h.at+1 : end]; reCopula.MatchString(after) { // "example.com must be left as it is"
				r.unclear = r.unclear || !rePlain.MatchString(after[:strings.IndexAny(after+",", ",.;!(\x00")])
			}
			at = h.at + 1
		}
		if len(hosts) == 0 && lineEnd && r.block != excludedBlock && firstHost == r.next && marks(s[start:end]) {
			r.block, r.blockStarted = targetBlock, false
		}
		return
	}

	object := s[cue:end]
	if len(hosts) > 0 {
		last := hosts[len(hosts)-1]
		if reTimeOnly.MatchString(s[last.at+1:end]) && len(hosts) == 1 || len(hosts) == 1 && actionOnly(s[cue:hosts[0].at]) {
			return // it limits when or how, so it neither names nor excludes the host
		}
		for i := range hosts {
			hosts[i].excluded = true
		}
		r.subdomains = r.subdomains || reSubdomains.MatchString(object)
		r.unclear = true
		return
	}

	heading := lineEnd && (strings.HasSuffix(strings.TrimRight(object, " *_"), ":") || r.listNext && firstHost == r.next && (reEmpty.MatchString(object) || reFollowing.MatchString(object)))
	r.pages = r.pages || rePath.MatchString(object)
	back := reBackRef.MatchString(object[:min(len(object), maxObject)])
	word := s[max(start, r.wordAt):cue]
	about := object
	if reStates.MatchString(word) && !strings.HasPrefix(strings.TrimSpace(object), ":") {
		// "example.com is out of scope for users", but "denial of service is out of scope"
		about = s[r.clauseAt:start]
		about = about[len(reBulletLine.FindString(about)):]
		if firstHost < r.next {
			about = ""
		}
	}
	about = strings.TrimLeft(about, " :–—")
	harmless := !reOwner.MatchString(word) && (r.others >= cue && r.others < end && r.others > 0 || harmlessObject(about))
	if heading {
		r.block, r.blockStarted = excludedBlock, false
		return
	}
	if harmless || r.block == excludedBlock && !back {
		return
	}
	if lineEnd && firstHost == r.next {
		r.block, r.blockStarted = excludedBlock, false
	}
	r.unclear = true
	several := false
	for _, m := range r.all[:r.next] {
		several = several || m.host != r.all[0].host
	}
	if !back && !reEmpty.MatchString(object) && !reCopula.MatchString(s[start:end]) && !(several && reScopeVerb.MatchString(object)) {
		return // about something else, which the host in front of it does not have to be
	}
	from := 0
	if firstHost < r.next { // in the same clause: about the hosts there
		from = firstHost
	}
	for i := from; i < r.next; i++ {
		r.all[i].excluded, r.all[i].partial = true, false
	}
}

// actionOnly reports whether a restriction forbids an action on the host after
// it, "run DoS against ", and not any other contact: "DoS or scans against ".
func actionOnly(object string) bool {
	if !reActionOn.MatchString(object) {
		return false
	}
	object = reLoadTest.ReplaceAllString(object, "")
	at := reAction.FindStringIndex(object)
	return at == nil || !reJoin.MatchString(object[:at[0]]) && !reContact.MatchString(object[at[1]:])
}

// harmlessObject reports whether a restriction on object, which names no host,
// is understood as one of an action, a part or a time.
func harmlessObject(object string) bool {
	if len(object) > maxObject {
		return false
	}
	if reWhen.MatchString(object) {
		return true
	}
	if reSendTo.MatchString(object) {
		return false
	}
	for i, part := range reListed.Split(object, 20) {
		at := reHarmless.FindStringIndex(part)
		if at == nil && (i == 0 || reWhole.MatchString(part)) || at != nil && reHostNoun.MatchString(part[at[1]:]) {
			return false
		}
	}
	return true
}

// marks reports whether the words before a host clearly name it as the target.
func marks(words string) bool {
	return hasMark(words) && reMarked.MatchString(words)
}

func hasMark(words string) bool {
	low := lowerASCII(words)
	return slices.ContainsFunc(markStems, func(stem string) bool { return strings.Contains(low, stem) })
}

// markStems is a cheap first check for markWords.
var markStems = []string{"target", "scope", "test", "scan", "assess", "audit", "attack", "evaluate", "focus", "hack", "exploit",
	"เป้าหมาย", "ขอบเขต", "ทดสอบ", "เจาะ", "สแกน", "ตรวจ", "ประเมิน", "โฟกัส", "โจมตี"}

func firstStart(all []hostMention, i int) int {
	if i < len(all) {
		return all[i].at
	}
	return 0
}
