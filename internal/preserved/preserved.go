package preserved

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const formatVersion = 1

// TagSize is the size of a provenance tag (key ID, then HMAC-SHA-256).
const TagSize = 4 + sha256.Size

// Snapshot is one preserved commit.
type Snapshot struct {
	Lineage [16]byte
	Version int64
	Digest  [sha256.Size]byte
	Tag     [TagSize]byte
	Tagged  bool
	// Record is the ancestry record's stored form at demotion.
	Record []byte
	// Bytes are the committed bytes.
	Bytes []byte
}

type stored struct {
	V       int             `json:"v"`
	Lineage string          `json:"lineage"`
	Version int64           `json:"version"`
	Digest  string          `json:"digest"`
	Tag     string          `json:"tag,omitempty"`
	Record  json.RawMessage `json:"record"`
	Bytes   []byte          `json:"bytes"`
}

// Encode is the stored form of s, after the same checks Decode makes.
func Encode(s Snapshot) ([]byte, error) {
	if err := check(s); err != nil {
		return nil, err
	}
	st := stored{
		V: formatVersion, Lineage: hex.EncodeToString(s.Lineage[:]), Version: s.Version,
		Digest: hex.EncodeToString(s.Digest[:]), Record: json.RawMessage(s.Record), Bytes: s.Bytes,
	}
	if s.Tagged {
		st.Tag = hex.EncodeToString(s.Tag[:])
	}
	b, err := json.Marshal(st)
	if err != nil {
		return nil, fmt.Errorf("preserved: encode: %w", err)
	}
	return b, nil
}

// Decode parses a stored form strictly.
func Decode(data []byte) (Snapshot, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st stored
	if err := dec.Decode(&st); err != nil {
		return Snapshot{}, fmt.Errorf("preserved: decode: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Snapshot{}, errors.New("preserved: trailing data")
	}
	if st.V != formatVersion {
		return Snapshot{}, fmt.Errorf("preserved: unknown format version %d", st.V)
	}
	s := Snapshot{Version: st.Version, Record: []byte(st.Record), Bytes: st.Bytes}
	if err := decodeHex("lineage", st.Lineage, s.Lineage[:]); err != nil {
		return Snapshot{}, err
	}
	if err := decodeHex("digest", st.Digest, s.Digest[:]); err != nil {
		return Snapshot{}, err
	}
	if st.Tag != "" {
		if err := decodeHex("tag", st.Tag, s.Tag[:]); err != nil {
			return Snapshot{}, err
		}
		s.Tagged = true
	}
	if err := check(s); err != nil {
		return Snapshot{}, err
	}
	return s, nil
}

func check(s Snapshot) error {
	switch {
	case s.Lineage == [16]byte{}:
		return errors.New("preserved: zero lineage")
	case s.Version <= 0:
		return errors.New("preserved: version must be positive")
	case len(s.Record) == 0 || !json.Valid(s.Record):
		return errors.New("preserved: missing or malformed ancestry record")
	case len(s.Bytes) == 0:
		return errors.New("preserved: no committed bytes")
	case sha256.Sum256(s.Bytes) != s.Digest:
		return errors.New("preserved: the committed bytes do not match their digest")
	}
	return nil
}

func decodeHex(field, text string, out []byte) error {
	b, err := hex.DecodeString(text)
	if err != nil || len(b) != len(out) {
		return fmt.Errorf("preserved: malformed %s", field)
	}
	copy(out, b)
	return nil
}
