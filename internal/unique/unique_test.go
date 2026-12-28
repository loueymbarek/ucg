package unique

import "testing"

func TestCheck(t *testing.T) {
	for text, ok := range map[string]bool{
		`{"a":1,"b":[{"a":2},{"a":3}]}`: true,
		`[[1],[2]]`:                     true,
		`{"a":1,"a":2}`:                 false,
		`{"a":1,"A":2}`:                 false,
		`{"k":1,"\u212a":2}`:            false, // the sign for kelvin, which Go reads as k
		`{"x":{"a":1,"a":2}}`:           false,
		`[[[1]]]`:                       true,
		`[[[[1]]]]`:                     false,
		``:                              false,
		`{`:                             false,
		`{"a"`:                          false,
		`{"a":`:                         false,
		`{"a":1`:                        false,
		`[1,`:                           false,
		`{1:2}`:                         false,
		`{"a":x}`:                       false,
	} {
		if err := Check([]byte(text), 3); (err == nil) != ok {
			t.Errorf("%s: %v", text, err)
		}
	}
}
