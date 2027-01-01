package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A waiting task lets the traffic of other hosts go only when its text names a host, and
// nothing in it may be one in another form.
func TestTextOfAWaitingTaskIsRead(t *testing.T) {
	names := newAgingNames([]string{"old.example.com", "10.0.0.5", "docs.example.org"})
	const shop = "Targets: shop.example.net, api.example.net\n\nReport every finding with a proof. TLS 1.2 is enough, see win.ini."
	holds := func(waits bool, texts ...string) bool {
		facts := db.AgingFacts{Tasks: []db.AgingTask{{ID: 1, Waits: waits}}}
		for _, text := range texts {
			facts.Names = append(facts.Names, db.AgingName{Holder: db.AgingHolder{Kind: "task", ID: 1}, Kind: "operator", Value: text})
		}
		return len(agingWork(facts, names, nil, func(db.AgingName) bool { return true }).all) == 1
	}
	for _, text := range []string{shop, "Test shop.example.net", "Targets:\n- shop.example.net\n- api.example.net\nReport it.", "shop.example.net\napi.example.net\n", "Test 10.0.0.0/24", "ทดสอบ shop.example.net หลายเทคนิคต่อจุด ต่อยอดจากสิ่งที่เจอ",
		// from our templates: whole addresses, files, and a sentence that begins with "host"
		shop + "\nห้าม SSRF ไป 0.0.0.0, 169.254.169.254, 127.0.0.1 หรือ metadata", shop + "\nUse 10.1.2.3 10.1.2.4", shop + "\nLS, ไฟล์หลุด .git/.env/backup", shop + "\nLook for .git, .env and .DS_Store.",
		shop + "\nจดเป็นข้อจำกัด ไม่รออนุมัติ. host ที่ timeout 3 ครั้ง = blocked"} {
		if holds(true, text) {
			t.Errorf("%q holds everything", text)
		}
	}
	for _, odd := range []string{
		"old dot example dot com", "old[dot]example (dot) com", "old จุด example จุด com", "old . example . com", "old. example. com", "old&#46;example&#46;com", "old·example·com",
		"old.exam\nple.com", "old.\nexample.com", "old-\nshop.example.com", "оld.example.com", // the first letter is Cyrillic
		"10 . 0 . 0 . 5", "10 0 0 5", "0.0.0.0, 10 0 0 5", "10.0.0.1, 2, 3, 4", "10. 0.0.5", "0.0.0.0, 169.254.169.254 5 5 5", "ไฟล์ .git ที่ old .example.com", "old .env.example.com", "old .com", "ร้านค้า. com", "shop. host", "๑๐.๐.๐.๕", "167772165", "0x0a000005", "0xa.0.0.5", "012.0.0.5",
		"[Uploaded Files (Absolute Paths)] worker can open them by path with Read/Bash:\n- /data/drafts/a1/uploads/hosts.txt (1 KB)",
	} {
		if !holds(true, shop+"\n\n"+odd) || !holds(true, shop, odd) {
			t.Errorf("%q is not seen", odd)
		}
		if holds(false, shop+"\n\n"+odd) {
			t.Errorf("%q of a task that does not wait", odd)
		}
	}
	for _, none := range []string{"", "Test the payment system of Example Ltd.", "Test the shop. Use https://crt.sh and x.oast.pro."} {
		if !holds(true, none) {
			t.Errorf("%q names no target", none)
		}
	}
}
