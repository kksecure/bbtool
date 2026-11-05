package csvinjection

import "testing"

func TestMarkerUnneutralised(t *testing.T) {
	marker := "=bbtoolcsvAABBCC"
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"first char of a cell after a comma", "id,name\n1,=bbtoolcsvAABBCC\n", true},
		{"first char of a cell after a semicolon", "id;name\n1;=bbtoolcsvAABBCC\n", true},
		{"first char of a cell after a tab (TSV)", "id\tname\n1\t=bbtoolcsvAABBCC\n", true},
		{"very start of the body", "=bbtoolcsvAABBCC,rest\n", true},
		{"inside a quoted cell (still live in Excel)", "id,name\n1,\"=bbtoolcsvAABBCC\"\n", true},
		{"neutralised with a leading apostrophe", "id,name\n1,'=bbtoolcsvAABBCC\n", false},
		{"neutralised with a leading space", "id,name\n1, =bbtoolcsvAABBCC\n", false},
		{"absent entirely", "id,name\n1,alice\n", false},
		{"present but not at a cell boundary (part of a word)", "id,name\n1,xyz=bbtoolcsvAABBCC\n", false},
	}
	for _, c := range cases {
		if got := markerUnneutralised(c.body, marker); got != c.want {
			t.Errorf("%s: markerUnneutralised=%v want %v", c.name, got, c.want)
		}
	}
}

func TestCSVContentType(t *testing.T) {
	cases := []struct {
		ct, url, cd string
		want        bool
	}{
		{"text/csv; charset=utf-8", "https://x/export", "", true},
		{"application/vnd.ms-excel", "https://x/report", "", true},
		{"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "https://x/r", "", true},
		{"text/html; charset=utf-8", "https://x/export.csv?q=1", "", true}, // extension wins
		{"application/octet-stream", "https://x/d", "attachment; filename=\"report.csv\"", true},
		{"text/html; charset=utf-8", "https://x/page?x=1", "", false},
		{"application/json", "https://x/api", "", false},
	}
	for _, c := range cases {
		if got := csvContentType(c.ct, c.url, c.cd); got != c.want {
			t.Errorf("csvContentType(%q,%q,%q)=%v want %v", c.ct, c.url, c.cd, got, c.want)
		}
	}
}
