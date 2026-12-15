package geoip

import (
	"bufio"
	"io"
	"strings"
)

// peeker lets ParseTable look at the first data line to choose a delimiter
// and still hand the whole stream to the CSV reader.
type peeker struct {
	br *bufio.Reader
}

func newPeeker(r io.Reader) *peeker { return &peeker{br: bufio.NewReaderSize(r, 64<<10)} }

func (p *peeker) Read(b []byte) (int, error) { return p.br.Read(b) }

// peekDataLine returns the first non-blank, non-comment line without
// consuming it. A dataset with no data lines is an empty table, not an error.
func (p *peeker) peekDataLine() (string, error) {
	for n := 1; ; n++ {
		buf, err := p.br.Peek(n * 4096)
		for _, ln := range strings.Split(string(buf), "\n") {
			ln = strings.TrimSpace(ln)
			if ln != "" && !strings.HasPrefix(ln, "#") {
				return ln, nil
			}
		}
		if err != nil {
			if err == io.EOF || err == bufio.ErrBufferFull {
				return "", nil
			}
			return "", err
		}
		if n > 64 {
			return "", nil
		}
	}
}
