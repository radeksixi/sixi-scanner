package filescan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
)

// A configuration file is read into a tree that remembers the line each key and value stands on,
// because a finding about a file is of use only with the place in it.

// jnode is one value of a JSON document.
type jnode struct {
	kind  byte // 'o' object, 'a' array, 's' string, 'n' number, 'b' true or false, 'z' null
	str   string
	truth bool
	line  int

	keys   []string
	klines []int
	vals   []*jnode

	items []*jnode
}

// get returns the member of an object under a key, the last one if the key is written twice,
// which is the one most readers of JSON keep.
func (n *jnode) get(key string) *jnode {
	if n == nil || n.kind != 'o' {
		return nil
	}
	for i := len(n.keys) - 1; i >= 0; i-- {
		if n.keys[i] == key {
			return n.vals[i]
		}
	}
	return nil
}

// lineOf returns the line a key of an object stands on, or the object's own line.
func (n *jnode) lineOf(key string) int {
	if n == nil {
		return 0
	}
	for i := len(n.keys) - 1; i >= 0; i-- {
		if n.keys[i] == key {
			return n.klines[i]
		}
	}
	return n.line
}

func (n *jnode) isObject() bool { return n != nil && n.kind == 'o' }
func (n *jnode) isString() bool { return n != nil && n.kind == 's' }

// text returns a string or a number as written, and whether the value was one of the two.
func (n *jnode) text() (string, bool) {
	if n == nil || (n.kind != 's' && n.kind != 'n') {
		return "", false
	}
	return n.str, true
}

// strings returns the strings and numbers of an array, in order.
func (n *jnode) strings() []string {
	if n == nil || n.kind != 'a' {
		return nil
	}
	out := make([]string, 0, len(n.items))
	for _, it := range n.items {
		if s, ok := it.text(); ok {
			out = append(out, s)
		}
	}
	return out
}

// maxDepth bounds how deep a document may nest. No configuration file nests so deep, and a file
// written to exhaust its reader does.
const maxDepth = 200

// parseJSONC reads a JSON document that may carry comments and trailing commas, as the
// configuration files of several editors do.
func parseJSONC(data []byte) (*jnode, error) {
	clean := cleanJSONC(data)
	idx := newLineIndex(clean)
	dec := json.NewDecoder(bytes.NewReader(clean))
	dec.UseNumber()
	root, err := readNode(dec, idx, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("line %d: text after the end of the document", idx.at(dec.InputOffset()))
	}
	return root, nil
}

func readNode(dec *json.Decoder, idx lineIndex, depth int) (*jnode, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("line %d: nested more than %d deep", idx.at(dec.InputOffset()), maxDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, where(err, dec, idx)
	}
	n := &jnode{line: idx.at(dec.InputOffset())}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n.kind = 'o'
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, where(err, dec, idx)
				}
				key, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("line %d: a key that is not a string", idx.at(dec.InputOffset()))
				}
				kline := idx.at(dec.InputOffset())
				v, err := readNode(dec, idx, depth+1)
				if err != nil {
					return nil, err
				}
				n.keys = append(n.keys, key)
				n.klines = append(n.klines, kline)
				n.vals = append(n.vals, v)
			}
		case '[':
			n.kind = 'a'
			for dec.More() {
				v, err := readNode(dec, idx, depth+1)
				if err != nil {
					return nil, err
				}
				n.items = append(n.items, v)
			}
		default:
			return nil, fmt.Errorf("line %d: unexpected %q", n.line, rune(t))
		}
		if _, err := dec.Token(); err != nil {
			return nil, where(err, dec, idx)
		}
	case string:
		n.kind, n.str = 's', t
	case json.Number:
		n.kind, n.str = 'n', t.String()
	case bool:
		n.kind, n.truth = 'b', t
	case nil:
		n.kind = 'z'
	}
	return n, nil
}

func where(err error, dec *json.Decoder, idx lineIndex) error {
	if errors.Is(err, io.EOF) {
		err = errors.New("the document ends before it is complete")
	}
	return fmt.Errorf("line %d: %v", idx.at(dec.InputOffset()), err)
}

// cleanJSONC blanks comments, trailing commas and a byte-order mark. Every byte keeps its place,
// so a line number counted in the result is a line number of the file.
func cleanJSONC(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	if len(out) >= 3 && out[0] == 0xEF && out[1] == 0xBB && out[2] == 0xBF {
		out[0], out[1], out[2] = ' ', ' ', ' '
	}

	inStr := false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inStr {
			switch c {
			case '\\':
				i++
			case '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			for i < len(out) && out[i] != '\n' {
				out[i] = ' '
				i++
			}
			i--
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			for i < len(out) {
				if out[i] == '*' && i+1 < len(out) && out[i+1] == '/' {
					out[i], out[i+1] = ' ', ' '
					i++
					break
				}
				if out[i] != '\n' {
					out[i] = ' '
				}
				i++
			}
		}
	}

	inStr = false
	for i := 0; i < len(out); i++ {
		c := out[i]
		if inStr {
			switch c {
			case '\\':
				i++
			case '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case ',':
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				out[i] = ' '
			}
		}
	}
	return out
}

// lineIndex maps a byte offset to its line.
type lineIndex []int

func newLineIndex(data []byte) lineIndex {
	var idx lineIndex
	for i, b := range data {
		if b == '\n' {
			idx = append(idx, i)
		}
	}
	return idx
}

// at returns the line, counted from one, of the byte before an offset: the offset a decoder
// reports is the one just past what it has read.
func (idx lineIndex) at(offset int64) int {
	off := int(offset) - 1
	if off < 0 {
		off = 0
	}
	return 1 + sort.Search(len(idx), func(i int) bool { return idx[i] >= off })
}

// lineAt returns the line of a byte offset in a text.
func lineAt(text string, offset int) int {
	if offset > len(text) {
		offset = len(text)
	}
	line := 1
	for i := 0; i < offset; i++ {
		if text[i] == '\n' {
			line++
		}
	}
	return line
}
