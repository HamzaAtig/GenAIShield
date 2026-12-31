package httpapi

import (
	"encoding/json"
	"testing"
)

// What the Java actuator binds, as observed with the parity harness: a number or a boolean may
// come as a string, an empty string or a null is "not set", the rest is refused.
func TestFlexibleBinding(t *testing.T) {
	type body struct {
		I optInt32 `json:"i"`
		L optInt64 `json:"l"`
		F optFloat `json:"f"`
		B optBool  `json:"b"`
	}
	accepted := map[string]func(b body) bool{
		`{"i":30}`:            func(b body) bool { return *b.I.intPtr() == 30 },
		`{"i":"30"}`:          func(b body) bool { return *b.I.intPtr() == 30 },
		`{"i":" 30 "}`:        func(b body) bool { return *b.I.intPtr() == 30 },
		`{"i":"-1"}`:          func(b body) bool { return *b.I.intPtr() == -1 },
		`{"i":""}`:            func(b body) bool { return b.I.intPtr() == nil },
		`{"i":null}`:          func(b body) bool { return b.I.intPtr() == nil },
		`{}`:                  func(b body) bool { return b.I.intPtr() == nil && b.F.ptr() == nil && b.B.ptr() == nil },
		`{"l":3000000000}`:    func(b body) bool { return *b.L.int64Ptr() == 3000000000 },
		`{"l":"3000000000"}`:  func(b body) bool { return *b.L.int64Ptr() == 3000000000 },
		`{"f":5}`:             func(b body) bool { return *b.F.ptr() == 5 },
		`{"f":"4.5"}`:         func(b body) bool { return *b.F.ptr() == 4.5 },
		`{"b":false}`:         func(b body) bool { return *b.B.ptr() == false },
		`{"b":"TRUE"}`:        func(b body) bool { return *b.B.ptr() == true },
		`{"b":"no"}`:          func(b body) bool { return *b.B.ptr() == false },
		`{"b":"on"}`:          func(b body) bool { return *b.B.ptr() == true },
		`{"b":"0"}`:           func(b body) bool { return *b.B.ptr() == false },
		`{"b":1}`:             func(b body) bool { return *b.B.ptr() == true },
		`{"b":0}`:             func(b body) bool { return *b.B.ptr() == false },
		`{"b":""}`:            func(b body) bool { return b.B.ptr() == nil },
		`{"unknown":"field"}`: func(b body) bool { return true },
	}
	for raw, check := range accepted {
		var b body
		if err := json.Unmarshal([]byte(raw), &b); err != nil || !check(b) {
			t.Errorf("%s: %v %+v", raw, err, b)
		}
	}
	refused := []string{
		`{"i":"many"}`, `{"i":1.5}`, `{"i":3000000000}`, `{"i":"3000000000"}`, `{"i":true}`, `{"i":[1]}`, `{"i":{}}`,
		`{"l":"1.0"}`, `{"f":"x"}`, `{"f":true}`, `{"f":[1]}`, `{"b":2}`, `{"b":1.0}`, `{"b":"maybe"}`, `{"b":{}}`,
	}
	for _, raw := range refused {
		var b body
		if err := json.Unmarshal([]byte(raw), &b); err == nil {
			t.Errorf("%s accepted: %+v", raw, b)
		}
	}
}
