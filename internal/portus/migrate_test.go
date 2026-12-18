package portus

import (
	"testing"
	"time"
)

func TestRubyHashToHeaders(t *testing.T) {
	cases := map[string]string{
		`{"Content-Type"=>"application/json"}`:                   "Content-Type: application/json\n",
		`{"Content-Type"=>"application/json", "X-A"=>"b \"c\""}`: "Content-Type: application/json\nX-A: b \"c\"\n",
		`{}`:         `{}`,
		`not a hash`: `not a hash`,
		``:           ``,
	}
	for in, want := range cases {
		if got := RubyHashToHeaders(in); got != want {
			t.Errorf("RubyHashToHeaders(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMySQLTime(t *testing.T) {
	want := time.Date(2026, 12, 18, 0, 30, 49, 0, time.UTC)
	for _, v := range []any{"2026-12-18 00:30:49", []byte("2026-12-18 00:30:49"), want.In(time.FixedZone("x", 3600))} {
		var m mysqlTime
		if err := m.Scan(v); err != nil {
			t.Fatalf("Scan(%v): %v", v, err)
		}
		if got := m.or(time.Time{}); !got.Equal(want) || got.Location() != time.UTC {
			t.Errorf("Scan(%v) = %v, want %v UTC", v, got, want)
		}
	}
	var m mysqlTime
	if err := m.Scan(nil); err != nil || m.valid {
		t.Errorf("Scan(nil) = valid %v, err %v", m.valid, err)
	}
	if err := m.Scan("0000-00-00 00:00:00"); err != nil || m.valid {
		t.Errorf("zero date = valid %v, err %v", m.valid, err)
	}
}
