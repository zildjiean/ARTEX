package db

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Text columns of a finding that no report prints as a text, by table. A hidden word
// that stands only there is not kept.
var findingTextsNotPrinted = map[string]string{
	"findings":        "severity worker asset_ids status verification_status report_state cvss_vector",
	"finding_retests": "status verdict snapshot error",
	// A report prints the method too, but it is one of a few fixed words.
	"assets":                   "type company_source icp bound_domains open_ports record_type record_value bundle_id category app_description app_icp service_type service_name favicon_mmh3 page_title technologies auth method params extra",
	"finding_traffic_bindings": "snapshot_id role",
	// The heads are encrypted and, like the bodies, attachments of the evidence.
	"traffic_evidence_snapshots":    "id source_traffic_id method content_type req_head resp_head req_hash resp_hash",
	"traffic_aging_releases":        "host", // whose traffic a person let go
	"xfinit_finding_picture_checks": "state edits updated_by original_sha256 copy_sha256 copy_mime real_sha256 real_mime page hidden",
	"xfinit_finding_pictures":       "source sha256 mime warnings traffic_id",
}

// When this fails, a finding has a new text: put it into findingTextColumns when a
// report prints it, otherwise into findingTextsNotPrinted.
func TestEachTextOfAFindingIsListed(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "finding_texts")
	for table := range findingTextsNotPrinted {
		var known []string
		for _, c := range findingTextColumns {
			if c.table == table {
				known = append(known, c.column)
			}
		}
		known = append(known, strings.Fields(findingTextsNotPrinted[table])...)
		columns, err := queryList(d, scanString, `SELECT column_name::text FROM information_schema.columns WHERE table_schema='public' AND table_name=$1
AND udt_name IN ('text','varchar','bpchar','json','jsonb','_text','_varchar','_json','_jsonb')`, table)
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(known)
		slices.Sort(columns)
		if !slices.Equal(known, columns) {
			t.Errorf("%s has the text columns\n%v, listed are\n%v", table, columns, known)
		}
	}
	// A new table that belongs to a finding.
	tables, err := queryList(d, scanString, `SELECT DISTINCT conrelid::regclass::text FROM pg_constraint WHERE contype='f' AND confrelid='findings'::regclass`)
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		if findingTextRows[table] == "" && findingTextsNotPrinted[table] == "" && table != "xfinit_finding_steps" {
			t.Errorf("the table %s belongs to a finding, but its texts are not listed", table)
		}
	}
	// A new field of a step.
	var step FindingStep
	var want []string
	for _, f := range findingStepFields {
		*f.get(&step) = f.name
		if f.name != "traffic_id" && f.name != "picture_id" {
			want = append(want, f.name)
		}
	}
	if got := step.Texts(); !slices.Equal(got, want) {
		t.Errorf("the texts of a step are %v, want %v", got, want)
	}
}

func TestHiddenWordsStayWhileATextHasThem(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "hidden_words")
	ctx := t.Context()
	_, f := stepsFixture(t, d, "hidden words")
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := d.Exec(query, args...); err != nil {
			t.Fatal(query, err)
		}
	}
	picture := func() int64 {
		t.Helper()
		p, err := addPicture(t, d, FindingPicture{FindingID: &f.FindingID})
		if err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO xfinit_finding_picture_checks(picture_id) VALUES($1)`, p.ID)
		return p.ID
	}
	gone, other := picture(), picture()
	exec(`INSERT INTO finding_retests(finding_id,status,snapshot) VALUES($1,'completed','{}')`, f.FindingID)
	exec(`INSERT INTO traffic_evidence_snapshots(id,source_traffic_id,captured_at,url,method,status,req_head,resp_head,req_hash,resp_hash,req_len,resp_len) VALUES('s','t',0,'','GET',200,'','','','',0,0)`)
	exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,position) VALUES($1,'s',0)`, f.FindingID)
	var asset int64
	if err := d.QueryRow(`INSERT INTO assets(type) VALUES('endpoint') RETURNING id`).Scan(&asset); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO assets(type,url) VALUES('endpoint','https://shop.example.com/elsewhere')`)
	exec(`UPDATE findings SET asset_ids=jsonb_build_array('no number',$2::bigint) WHERE id=$1`, f.FindingID, asset)
	// Each text has a word of its own. The words of another finding or asset do not count.
	_, foreign := stepsFixture(t, d, "another finding")
	exec(`UPDATE findings SET summary='elsewhere' WHERE id=$1`, foreign.FindingID)
	where := map[string]string{"assets": fmt.Sprintf("id=%d", asset), "findings": fmt.Sprintf("id=%d", f.FindingID), "xfinit_finding_pictures": fmt.Sprintf("id=%d", other), "xfinit_finding_picture_checks": fmt.Sprintf("picture_id=%d", other)}
	set := func(i int, text string) {
		t.Helper()
		c := findingTextColumns[i]
		at := where[c.table]
		if at == "" {
			at = "true"
		}
		exec(`UPDATE `+c.table+` SET `+c.column+`=$1 WHERE `+at, text)
	}
	var words []string
	for i := range findingTextColumns {
		words = append(words, fmt.Sprintf("hidden word %02d", i))
		set(i, fmt.Sprintf("https://shop.example.com/HIDDEN%%20word%%20%02d/", i))
	}
	exec(`UPDATE xfinit_finding_pictures SET original_deleted_at=now(),title='elsewhere' WHERE id=$1`, gone)
	exec(`UPDATE xfinit_finding_picture_checks SET hidden=$1::text[] WHERE picture_id=ANY($2::bigint[])`, append(slices.Clone(words), "elsewhere"), []int64{gone, other})
	check := func(when string, want []string) {
		t.Helper()
		got, err := queryList(d, scanString, `SELECT unnest(hidden) FROM xfinit_finding_picture_checks WHERE picture_id=$1`, gone)
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: got %v, want %v: %v", when, got, want, err)
		}
	}
	prune := func() {
		t.Helper()
		if err := d.PruneHidden(ctx); err != nil {
			t.Fatal(err)
		}
	}
	prune()
	check("all texts have their word", words)
	for i, c := range findingTextColumns {
		switch c.kind { // the saves that do it at once
		case "name":
			empty := ""
			if _, _, _, err := d.PatchFinding(ctx, f.FindingID, FindingPatch{Name: &empty}); err != nil {
				t.Fatal(err)
			}
		case "report":
			var node int64
			if err := d.QueryRow(`SELECT node_id FROM findings WHERE id=$1`, f.FindingID).Scan(&node); err != nil {
				t.Fatal(err)
			}
			if n, err := d.SetFindingReportByNodeID(node, "a new report"); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		default:
			if c.column == "app_name" { // the last one of the asset
				exec(`UPDATE findings SET asset_ids='[]' WHERE id=$1`, f.FindingID)
			} else {
				set(i, "")
			}
			prune()
		}
		check(c.table+"."+c.column+" changed", words[i+1:])
	}
	var kept int
	if err := d.QueryRow(`SELECT cardinality(hidden) FROM xfinit_finding_picture_checks WHERE picture_id=$1`, other).Scan(&kept); err != nil || kept != len(words)+1 {
		t.Fatalf("a picture with its original has %d words: %v", kept, err)
	}
}
