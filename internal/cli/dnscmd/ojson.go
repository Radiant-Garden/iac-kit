package dnscmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// value is JSON that keeps the order of an object's keys, as jq did: a
// listing's zones and a state's resources are read in the order written.
type value struct {
	kind byte // 'o' object, 'a' array, 's' string, 'n' number, 'b' bool, 'z' null
	keys []string
	vals []*value
	arr  []*value
	str  string
	num  json.Number
	b    bool
}

func parseJSON(data []byte) (*value, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("more than one value")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder) (*value, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			v := &value{kind: 'o'}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k := kt.(string)
				c, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				v.set(k, c)
			}
			_, err := dec.Token()
			return v, err
		case '[':
			v := &value{kind: 'a', arr: []*value{}}
			for dec.More() {
				c, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				v.arr = append(v.arr, c)
			}
			_, err := dec.Token()
			return v, err
		}
	case string:
		return &value{kind: 's', str: t}, nil
	case json.Number:
		return &value{kind: 'n', num: t}, nil
	case bool:
		return &value{kind: 'b', b: t}, nil
	case nil:
		return &value{kind: 'z'}, nil
	}
	return nil, fmt.Errorf("unexpected %v", tok)
}

// set puts a key, keeping the place of one that is there already (jq's `*`).
func (v *value) set(k string, c *value) {
	for i, x := range v.keys {
		if x == k {
			v.vals[i] = c
			return
		}
	}
	v.keys = append(v.keys, k)
	v.vals = append(v.vals, c)
}

func (v *value) get(k string) *value {
	if v == nil || v.kind != 'o' {
		return nil
	}
	for i, x := range v.keys {
		if x == k {
			return v.vals[i]
		}
	}
	return nil
}

func (v *value) isNull() bool { return v == nil || v.kind == 'z' }

// merge is jq's `a * b`: objects merged key by key, everything else replaced.
func merge(a, b *value) *value {
	if a == nil || a.kind != 'o' || b.kind != 'o' {
		return b
	}
	out := &value{kind: 'o', keys: append([]string{}, a.keys...), vals: append([]*value{}, a.vals...)}
	for i, k := range b.keys {
		out.set(k, merge(out.get(k), b.vals[i]))
	}
	return out
}

// text is jq's tostring: a string as it is, anything else as JSON.
func (v *value) text() string {
	switch v.kind {
	case 's':
		return v.str
	case 'n':
		return v.num.String()
	case 'b':
		if v.b {
			return "true"
		}
		return "false"
	case 'z':
		return "null"
	}
	data, _ := json.Marshal(v.plain())
	return string(data)
}

func (v *value) plain() any {
	switch v.kind {
	case 'o':
		m := map[string]any{}
		for i, k := range v.keys {
			m[k] = v.vals[i].plain()
		}
		return m
	case 'a':
		l := []any{}
		for _, c := range v.arr {
			l = append(l, c.plain())
		}
		return l
	case 's':
		return v.str
	case 'n':
		return v.num
	case 'b':
		return v.b
	}
	return nil
}

// walk visits every value in jq's `..` order: a value, then what is in it.
func (v *value) walk(f func(*value)) {
	f(v)
	for _, c := range v.vals {
		c.walk(f)
	}
	for _, c := range v.arr {
		c.walk(f)
	}
}
