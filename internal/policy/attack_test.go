package policy

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// A name that is in policy.json twice is a mistake. The later entry must not
// silently replace a stricter one.
func TestAttackDuplicateKeysAreRefused(t *testing.T) {
	const strict = `{"gateway":"g","projects":["a"],"min_level":3,"mode":"enforce"}`
	const weak = `{"gateway":"g","projects":["a"],"min_level":1,"mode":"observe"}`
	for name, doc := range map[string]string{
		"environment twice":  `{"environments":{"production":` + strict + `,"production":` + weak + `}}`,
		"environments twice": `{"environments":{"production":` + strict + `},"environments":{"production":` + weak + `}}`,
		"min_level twice":    `{"environments":{"production":{"gateway":"g","projects":["a"],"min_level":3,"min_level":1,"mode":"enforce"}}}`,
		"other letter case":  `{"environments":{"production":{"gateway":"g","projects":["a"],"min_level":3,"mode":"enforce","Mode":"observe"}}}`,
	} {
		r, err := Load([]byte(doc))
		if err != nil {
			continue
		}
		d, _ := r.Decide(context.Background(), Input{Project: "a", Environment: "production", Level: 1})
		t.Errorf("%s: loaded, and L1 gets allow=%v would_deny=%v", name, d.Allow, d.WouldDeny)
	}
}

// A large policy.json must not make decisions run into the one second limit, and
// many different requests must not grow the memory.
func TestAttackLargePolicyAndManyRequests(t *testing.T) {
	var projects, envs []string
	for i := range 2000 {
		projects = append(projects, fmt.Sprintf(`"p%d"`, i))
		envs = append(envs, fmt.Sprintf(`"e%d":{"gateway":"g","projects":["a"],"min_level":1,"mode":"enforce"}`, i))
	}
	envs = append(envs, `"mode":{"gateway":"g","projects":[`+strings.Join(projects, ",")+`],"min_level":1,"mode":"enforce"}`)
	r, err := Load([]byte(`{"environments":{` + strings.Join(envs, ",") + `}}`))
	if err != nil {
		t.Fatal(err)
	}
	heap := func() int64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	for i := range 1500 {
		in, want := Input{Project: fmt.Sprintf("p%d", i), Environment: "mode", Level: 1}, true
		if i%2 == 1 {
			in, want = Input{Project: "a", Environment: fmt.Sprintf("x%d", i), Level: 1}, false
		}
		if d, err := r.Decide(context.Background(), in); err != nil || d.Allow != want {
			t.Fatal(in, d, err)
		}
	}
	if grown := heap() - before; grown > 20<<20 {
		t.Error("memory grew by", grown)
	}
	runtime.KeepAlive(r)
}
