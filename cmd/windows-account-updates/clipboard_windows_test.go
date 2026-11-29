//go:build windows

package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDecodeCopiedUploadCode(t *testing.T) {
	valid := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	var fixture [uploadCodeLength + 1]uint16
	for index, character := range valid {
		fixture[index] = uint16(character)
	}
	got, err := decodeCopiedUploadCode(&fixture)
	if err != nil || string(got) != valid {
		t.Fatal("rejected canonical clipboard fixture")
	}
	for _, changed := range []struct {
		index int
		value uint16
	}{
		{uploadCodeLength, '\n'}, {0, 0}, {0, 0x100}, {0, '='}, {uploadCodeLength - 1, 'B'},
	} {
		tampered := fixture
		tampered[changed.index] = changed.value
		if got, err := decodeCopiedUploadCode(&tampered); got != nil || err == nil {
			t.Fatal("accepted invalid clipboard fixture")
		}
	}
}
