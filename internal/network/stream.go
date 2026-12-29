package network

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"unicode/utf8"
)

// stream reads one input file as lines. It counts the bytes as given and as
// expanded, hashes the bytes as given, and refuses a file that crosses a limit
// at the point it is crossed.
type stream struct {
	name string
	rc   io.ReadCloser
	raw  *meter
	r    *bufio.Reader // lines come from here
	gz   *gzip.Reader
	br   *bufio.Reader // the file as given, under the gzip reader

	members  int
	expanded int64
	lines    int64
	partial  string // PartialTruncatedGzip when a gzip file ends early
	done     bool
	endsNL   bool // the last line read ended with a newline
	lastLine []byte
	buf      []byte
	setBytes *int64 // expanded bytes of the whole command
}

// meter counts and hashes what it passes on.
type meter struct {
	r io.Reader
	h hash.Hash
	n int64
}

func (m *meter) Read(p []byte) (int, error) {
	n, err := m.r.Read(p)
	m.h.Write(p[:n])
	m.n += int64(n)
	return n, err
}

func (s *stream) sum() string { return hex.EncodeToString(s.raw.h.Sum(nil)) }

// expandReader enforces the limits on decompressed bytes.
type expandReader struct {
	s *stream
	r io.Reader
}

func (e *expandReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	e.s.expanded += int64(n)
	*e.s.setBytes += int64(n)
	switch {
	case e.s.expanded > lim.expanded:
		return n, refuse(CodeTooLarge, e.s.name, "the file expands past %d bytes", int64(lim.expanded))
	case *e.s.setBytes > lim.setBytes:
		return n, refuse(CodeTooLarge, "", "the files expand past %d bytes together", int64(lim.setBytes))
	case e.s.gz != nil && e.s.expanded > lim.expansionAfter && e.s.expanded > lim.expansion*e.s.raw.n:
		return n, refuse(CodeTooLarge, e.s.name, "the gzip file expands more than %d times (%d bytes from %d)", lim.expansion, e.s.expanded, e.s.raw.n)
	}
	return n, err
}

// rawLimit refuses a file larger than the limit as given.
type rawLimit struct {
	m    *meter
	name string
	r    io.Reader
}

func (l *rawLimit) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.m.n > lim.fileBytes {
		return n, refuse(CodeTooLarge, l.name, "the file is over %d bytes", int64(lim.fileBytes))
	}
	return n, err
}

var (
	gzipMagic = []byte{0x1f, 0x8b}
	archives  = [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06"), []byte("7z\xbc\xaf\x27\x1c"), []byte("Rar!"), {0xfd, '7', 'z', 'X', 'Z', 0},
		[]byte("BZh"), {0x28, 0xb5, 0x2f, 0xfd}}
)

func isArchive(b []byte) bool {
	for _, m := range archives {
		if bytes.HasPrefix(b, m) {
			return true
		}
	}
	return len(b) > 262 && string(b[257:262]) == "ustar"
}

// openStream opens the file and checks what it is made of before any line is
// read.
func openStream(f File, setBytes *int64) (*stream, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	s := &stream{name: f.Name, rc: rc, setBytes: setBytes}
	s.raw = &meter{r: rc, h: sha256.New()}
	s.br = bufio.NewReaderSize(&rawLimit{m: s.raw, name: f.Name, r: s.raw}, 64<<10)
	head, err := s.br.Peek(4096)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		rc.Close()
		return nil, err
	}
	var src io.Reader = s.br
	if bytes.HasPrefix(head, gzipMagic) {
		zr, err := gzip.NewReader(s.br)
		if err != nil {
			rc.Close()
			return nil, refuse(CodeMalformed, f.Name, "the gzip header cannot be read")
		}
		zr.Multistream(false)
		s.gz, s.members = zr, 1
		src = &memberReader{s: s}
	}
	s.r = bufio.NewReaderSize(&expandReader{s: s, r: src}, 64<<10)
	first, err := s.r.Peek(4096)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		rc.Close()
		return nil, s.mapErr(err)
	}
	if err := checkHead(f.Name, first, s.gz != nil); err != nil {
		rc.Close()
		return nil, err
	}
	if bytes.HasPrefix(first, []byte{0xEF, 0xBB, 0xBF}) {
		s.r.Discard(3)
	}
	return s, nil
}

// memberReader reads gzip members one after the other, at most lim.members.
type memberReader struct{ s *stream }

func (m *memberReader) Read(p []byte) (int, error) {
	s := m.s
	for {
		n, err := s.gz.Read(p)
		if n > 0 {
			return n, nil
		}
		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			if s.members >= lim.members {
				if _, perr := s.br.Peek(1); perr == nil {
					return 0, refuse(CodeTooLarge, s.name, "more than %d gzip members", lim.members)
				}
				return 0, io.EOF
			}
			if _, perr := s.br.Peek(1); perr != nil {
				return 0, io.EOF
			}
			if rerr := s.gz.Reset(s.br); rerr != nil {
				if errors.Is(rerr, io.ErrUnexpectedEOF) || errors.Is(rerr, io.EOF) {
					s.partial = PartialTruncatedGzip
					return 0, io.EOF
				}
				return 0, refuse(CodeMalformed, s.name, "a gzip member cannot be read")
			}
			s.gz.Multistream(false)
			s.members++
		case errors.Is(err, io.ErrUnexpectedEOF):
			s.partial = PartialTruncatedGzip
			return 0, io.EOF
		default:
			var re *RefusedError
			if errors.As(err, &re) {
				return 0, err
			}
			return 0, refuse(CodeMalformed, s.name, "the gzip stream is corrupt")
		}
	}
}

func (s *stream) mapErr(err error) error {
	var re *RefusedError
	if errors.As(err, &re) {
		return err
	}
	return refuse(CodeMalformed, s.name, "the file cannot be read")
}

// checkHead refuses what is not text a log could be: an archive, HTML, UTF-16.
func checkHead(name string, first []byte, gz bool) error {
	t := bytes.TrimPrefix(first, []byte{0xEF, 0xBB, 0xBF})
	switch {
	case bytes.HasPrefix(t, []byte{0xFF, 0xFE}) || bytes.HasPrefix(t, []byte{0xFE, 0xFF}):
		return refuse(CodeEncoding, name, "the file is UTF-16; export it as UTF-8")
	case isArchive(t):
		return refuse(CodeNotAnExport, name, "the file is an archive, not a log")
	case bytes.IndexByte(t[:min(len(t), 1024)], 0) >= 0:
		return refuse(CodeEncoding, name, "the file holds NUL bytes (UTF-16 or binary); export it as UTF-8")
	}
	trim := bytes.TrimLeft(t, " \t\r\n")
	if len(trim) > 0 && trim[0] == '<' {
		return refuse(CodeNotAnExport, name, "the file is HTML or XML, not a log")
	}
	if len(trim) == 0 && len(first) == 0 {
		return refuse(CodeMissingField, name, "the file is empty")
	}
	return nil
}

// next returns the next line without its line end. tooLong is true when the
// line was over the limit; its first MaxLine bytes are returned and the rest
// was skipped. The slice is valid until the next call. ok is false at the end.
func (s *stream) next() (line []byte, tooLong, ok bool, err error) {
	if s.done {
		return nil, false, false, nil
	}
	s.buf = s.buf[:0]
	for {
		chunk, rerr := s.r.ReadSlice('\n')
		if len(s.buf)+len(chunk) > MaxLine+2 && !tooLong {
			tooLong = true
			s.buf = append(s.buf, chunk[:max(0, min(len(chunk), MaxLine+2-len(s.buf)))]...)
		} else if !tooLong {
			s.buf = append(s.buf, chunk...)
		}
		switch {
		case rerr == nil:
			s.endsNL = true
		case errors.Is(rerr, bufio.ErrBufferFull):
			continue
		case errors.Is(rerr, io.EOF):
			s.done = true
			if len(s.buf) == 0 && len(chunk) == 0 {
				return nil, false, false, nil
			}
			s.endsNL = false
		default:
			s.done = true
			return nil, false, false, s.mapErr(rerr)
		}
		break
	}
	s.lines++
	if s.lines > lim.lines {
		return nil, false, false, refuse(CodeTooLarge, s.name, "more than %d lines", lim.lines)
	}
	line = s.buf
	line = bytes.TrimSuffix(line, []byte{'\n'})
	line = bytes.TrimSuffix(line, []byte{'\r'})
	if tooLong {
		line = line[:min(len(line), MaxLine)]
	}
	s.lastLine = line
	return line, tooLong, true, nil
}

func (s *stream) close() { s.rc.Close() }

func validUTF8(b []byte) bool { return utf8.Valid(b) }
