package protocol

import "testing"

func TestInheritFallbacks(t *testing.T) {
	global, globalH1, site, exact := 1, 2, 3, 4
	for range 100 {
		table := map[string]map[string]map[string]*int{
			"":      {"": {"": &global, "/global": &global}, "http/1.1": {"/pref": &globalH1, "/other": &globalH1}},
			"site":  {"": {"": &site, "/pref": &site}, "http/1.1": {"/ws": &exact}},
			"named": {"http/1.1": {"/ws": &exact}},
			"only":  {"custom": {"/ws": &exact}},
		}
		InheritFallbacks(table)
		paths := table["site"]["http/1.1"]
		if paths[""] != &site || paths["/pref"] != &site || paths["/ws"] != &exact || paths["/other"] != &globalH1 || paths["/global"] != &global {
			t.Fatalf("unexpected precedence: %v", paths)
		}
		if table["only"]["custom"][""] != &global || table["named"]["http/1.1"][""] != &global || table["only"]["custom"]["/other"] != nil {
			t.Fatal("missing default or leaked ALPN scope")
		}
		if table[""][""]["/ws"] != nil || table["named"][""]["/pref"] != nil {
			t.Fatal("leaked name scope")
		}
	}
}
