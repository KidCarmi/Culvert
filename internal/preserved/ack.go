package preserved

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Ack is a leader's acknowledgement of a preserved snapshot's tuple: the
// leader has decided on it durably (ADR-0064 part D7b), so the standby stops
// stating it. It names the tuple only; a different tuple is not acknowledged.
type Ack struct {
	Lineage [16]byte
	Version int64
}

type storedAck struct {
	V       int    `json:"v"`
	Lineage string `json:"lineage"`
	Version int64  `json:"version"`
}

// EncodeAck is the stored form of a, after the same checks DecodeAck makes.
func EncodeAck(a Ack) ([]byte, error) {
	if err := checkAck(a); err != nil {
		return nil, err
	}
	b, err := json.Marshal(storedAck{V: formatVersion, Lineage: hex.EncodeToString(a.Lineage[:]), Version: a.Version})
	if err != nil {
		return nil, fmt.Errorf("preserved: encode ack: %w", err)
	}
	return b, nil
}

// DecodeAck parses an acknowledgement's stored form strictly.
func DecodeAck(data []byte) (Ack, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var st storedAck
	if err := dec.Decode(&st); err != nil {
		return Ack{}, fmt.Errorf("preserved: decode ack: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Ack{}, errors.New("preserved: ack: trailing data")
	}
	if st.V != formatVersion {
		return Ack{}, fmt.Errorf("preserved: ack: unknown format version %d", st.V)
	}
	a := Ack{Version: st.Version}
	if err := decodeHex("ack lineage", st.Lineage, a.Lineage[:]); err != nil {
		return Ack{}, err
	}
	if err := checkAck(a); err != nil {
		return Ack{}, err
	}
	return a, nil
}

func checkAck(a Ack) error {
	switch {
	case a.Lineage == [16]byte{}:
		return errors.New("preserved: ack: zero lineage")
	case a.Version <= 0:
		return errors.New("preserved: ack: version must be positive")
	}
	return nil
}
