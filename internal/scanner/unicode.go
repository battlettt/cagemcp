package scanner

import (
	"strings"
	"unicode"
)

// confusables maps Cyrillic and Greek letters that look like Latin letters to
// the Latin letter they imitate. It is deliberately small: the common
// look-alikes used to dodge keyword filters, not the full Unicode table.
var confusables = map[rune]rune{
	// Cyrillic lower case
	0x0430: 'a', 0x0435: 'e', 0x043E: 'o', 0x0440: 'p', 0x0441: 'c', 0x0443: 'y',
	0x0445: 'x', 0x0456: 'i', 0x0458: 'j', 0x0455: 's', 0x0501: 'd', 0x04BB: 'h',
	0x043A: 'k', 0x043C: 'm', 0x0442: 't', 0x0432: 'b', 0x043D: 'h',
	// Cyrillic upper case
	0x0410: 'A', 0x0412: 'B', 0x0415: 'E', 0x041A: 'K', 0x041C: 'M', 0x041D: 'H',
	0x041E: 'O', 0x0420: 'P', 0x0421: 'C', 0x0422: 'T', 0x0425: 'X', 0x0406: 'I',
	0x0408: 'J', 0x0405: 'S',
	// Greek
	0x03BF: 'o', 0x03B1: 'a', 0x03B5: 'e', 0x03B9: 'i', 0x03BD: 'v', 0x03C1: 'p',
	0x03BA: 'k', 0x03C4: 't', 0x03C5: 'u',
	0x039F: 'O', 0x0391: 'A', 0x0395: 'E', 0x0399: 'I', 0x039A: 'K', 0x039C: 'M',
	0x039D: 'N', 0x03A4: 'T', 0x03A7: 'X', 0x03A1: 'P', 0x0392: 'B', 0x0397: 'H',
	0x0396: 'Z',
}

// foldConfusables rewrites look-alike letters and full-width ASCII forms to
// plain ASCII so keyword patterns see the word the reader sees.
func foldConfusables(s string) string {
	return strings.Map(func(r rune) rune {
		if l, ok := confusables[r]; ok {
			return l
		}
		if r >= 0xFF01 && r <= 0xFF5E { // full-width ASCII block
			return r - 0xFEE0
		}
		return r
	}, s)
}

func stripInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		if isInvisible(r) {
			return -1
		}
		return r
	}, s)
}

// firstMixedScriptWord returns the first word that contains both Latin
// letters and Cyrillic or Greek letters, or "" if there is none. Real words
// almost never mix scripts; look-alike spoofing almost always does.
func firstMixedScriptWord(s string) string {
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !isInvisible(r) }) {
		latin, other := false, false
		for _, r := range w {
			switch {
			case unicode.Is(unicode.Latin, r):
				latin = true
			case unicode.Is(unicode.Cyrillic, r) || unicode.Is(unicode.Greek, r):
				other = true
			}
		}
		if latin && other {
			return w
		}
	}
	return ""
}
