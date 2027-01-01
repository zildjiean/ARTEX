package agent

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// A fingerprint of class, asset and path alone cannot tell two defects of one page apart.
// When the names of the findings then name different things ("XSS in the avatar", "XSS in
// the comment"), it is no certain repeat: the decision model is asked, and without one
// there are two findings. A lost finding is worse than a double.

// Words of a name that do not say where the defect is, besides those of genericNameRe.
var vagueNameWords = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(`sql sqli nosql ssrf csrf xsrf rce lfi rfi ssti xxe crlf cors boolean time error union second order out band oob
		command code execution template traversal inclusion disclosure exposure leak leakage forgery request server remote local file path
		verified re confirmed again new repeat retest possible potential severe critical high medium low severity authenticated unauthorized unauthorised authentication
		vulnerable vulnerability bug flaw defect weakness problem missing lack lacks check validation encoding escaping sanitization output unsafe improper
		allow allows enable enables lead leads cause causes expose exposes run runs execute executes trigger triggers using through from any arbitrary all other user users data
		page pages form forms box field fields parameter param parameters input inputs value values button upload section area feature function endpoint endpoints route api url http https get post put patch delete
		payload html js victim visitor visitors browser response website server-side client-side`) {
		out[w] = true
	}
	return out
}()

var (
	nameHostRe = regexp.MustCompile(`(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d+)?\b`)
	thaiRunRe  = regexp.MustCompile(`\p{Thai}+`)
	latinRunRe = regexp.MustCompile(`[a-z0-9_]*[a-z][a-z0-9_]*`)
	// The same for Thai, where the longer word comes first. They are cut out of the text.
	vagueThaiRe = regexp.MustCompile(`ช่องโหว่|ช่องทาง|ช่อง|ฟิลด์|ฟีลด์|พารามิเตอร์|พารามีเตอร์|ตัวแปร|อินพุต|อินพุท|แบบฟอร์ม|ฟอร์ม|หน้าเว็บ|เว็บไซต์|เว็บ|หน้าจอ|หน้า|ปุ่ม|กล่อง|ระบบ|` +
		`ผู้ใช้อื่น|ผู้ใช้งาน|ผู้ใช้|ผู้อื่น|คนอื่น|ข้อมูล|อัปโหลด|อัพโหลด|สคริปต์|การฝัง|ฝัง|การโจมตี|โจมตี|การรัน|ทำให้|สามารถ|ยืนยันแล้ว|ยืนยัน|อีกครั้ง|ซ้ำ|พบว่า|พบ|สำหรับ|ผ่านทาง|ผ่าน|ภายใน|ใน|บน|ที่|ของ|แบบ|ชนิด|ประเภท|และ|หรือ|จาก|ไปยัง|โดย|ด้วย|ถูกเก็บ|ถูก|สะท้อน|ตอน|เมื่อ|ขณะ|แล้ว|ให้|กับ|ทุก|เป็น|ซึ่ง|ได้|มี|ไม่`)
)

// thingsNamed are the words of a name that say where the defect is, without the class and
// the path, which the fingerprint has compared. Thai words stay together as they are written.
func thingsNamed(in db.RecordFindingInput) (latin, thai []string) {
	name := fpURLRe.ReplaceAllString(in.Name, " ")
	for _, re := range []*regexp.Regexp{fpMethodPathRe, fpBarePathRe, nameHostRe} {
		name = re.ReplaceAllString(name, " ")
	}
	known := latinRunRe.FindAllString(strings.ToLower(in.VulnClass), -1)
	for _, path := range placesOf(in.Name + "\n" + in.Summary + "\n" + in.Evidence)[1] {
		known = append(known, latinRunRe.FindAllString(path, -1)...)
	}
	singular := func(w string) string {
		if len(w) > 3 && !strings.HasSuffix(w, "ss") {
			return strings.TrimSuffix(w, "s")
		}
		return w
	}
	for i, w := range known {
		known[i] = singular(w)
	}
	for _, w := range latinRunRe.FindAllString(strings.ToLower(name), -1) {
		if vagueNameWords[w] || noFieldNames[w] || genericNameRe.MatchString(" "+w+" ") || slices.Contains(known, singular(w)) {
			continue
		}
		latin = append(latin, singular(w))
	}
	for _, run := range thaiRunRe.FindAllString(vagueThaiRe.ReplaceAllString(name, " "), -1) {
		if utf8.RuneCountInString(run) > 2 { // less is what is left of a word
			thai = append(thai, run)
		}
	}
	return latin, thai
}

// nameDifferentThings: both names say where, in the same script, and share no word of it.
func nameDifferentThings(a, b db.RecordFindingInput) bool {
	latinA, thaiA := thingsNamed(a)
	latinB, thaiB := thingsNamed(b)
	if slices.ContainsFunc(latinA, func(w string) bool { return slices.Contains(latinB, w) }) {
		return false
	}
	// A run of Thai is a phrase, and another report writes the phrase anew: "อ่านคำสั่งซื้อ"
	// and "ดูคำสั่งซื้อ". Five signs in a row are a word that both have.
	if slices.ContainsFunc(thaiA, func(x string) bool {
		return slices.ContainsFunc(thaiB, func(y string) bool {
			return x == y || shareRun([]rune(x), y, 5)
		})
	}) {
		return false
	}
	return len(latinA) > 0 && len(latinB) > 0 || len(thaiA) > 0 && len(thaiB) > 0
}

// shareRun: n signs in a row of a are in b too.
func shareRun(a []rune, b string, n int) bool {
	for i := 0; i+n <= len(a); i++ {
		if strings.Contains(b, string(a[i:i+n])) {
			return true
		}
	}
	return false
}

// onlyPathKnown: the endpoint in the fingerprint of this finding has no parameter.
func onlyPathKnown(in db.RecordFindingInput) bool {
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	if systemicFindingKey(in, corpus) != "" {
		return false
	}
	_, host := canonicalFindingAssetKey(in.AssetIDs, corpus)
	key := canonicalFindingEndpointKey(corpus, host)
	return key != "" && !strings.Contains(key, "|params:")
}
