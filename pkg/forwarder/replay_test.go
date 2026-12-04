package forwarder

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
)

type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error {
	b.closed = true
	return nil
}

func TestReplayBody(t *testing.T) {
	for _, size := range []int{0, 1024, defaultReplayMemoryBytes + 12345} {
		t.Run(testSizeName(size), func(t *testing.T) {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i % 251)
			}
			source := &trackedBody{Reader: bytes.NewReader(payload)}
			body := newReplayBody(source, defaultReplayMemoryBytes)

			var initial bytes.Buffer
			buf := make([]byte, 997)
			for {
				n, err := body.Read(buf)
				initial.Write(buf[:n])
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatalf("initial read: %v", err)
				}
			}
			if !bytes.Equal(initial.Bytes(), payload) {
				t.Fatal("initial read changed the body")
			}
			if err := body.Close(); err != nil {
				t.Fatalf("close initial body: %v", err)
			}

			var file *os.File
			if size > defaultReplayMemoryBytes {
				file = body.file
				if file == nil {
					t.Fatal("large body did not spill to a file")
				}
				if _, err := os.Stat(file.Name()); !os.IsNotExist(err) {
					t.Fatalf("spool file was not unlinked: %v", err)
				}
			} else if body.file != nil {
				t.Fatal("small body unexpectedly spilled to a file")
			}

			first, err := body.getBody()
			if err != nil {
				t.Fatalf("first replay: %v", err)
			}
			second, err := body.getBody()
			if err != nil {
				t.Fatalf("second replay: %v", err)
			}
			prefix := make([]byte, 11)
			n, err := io.ReadFull(first, prefix)
			if err != nil && err != io.ErrUnexpectedEOF && !(err == io.EOF && size == 0) {
				t.Fatalf("read replay prefix: %v", err)
			}
			secondPayload, err := io.ReadAll(second)
			if err != nil {
				t.Fatalf("read second replay: %v", err)
			}
			if !bytes.Equal(secondPayload, payload) {
				t.Fatal("second replay was affected by the first reader")
			}
			remainder, err := io.ReadAll(first)
			if err != nil {
				t.Fatalf("read first replay remainder: %v", err)
			}
			if !bytes.Equal(append(prefix[:n], remainder...), payload) {
				t.Fatal("first replay differed from the original")
			}
			_ = first.Close()
			_ = second.Close()

			body.finalize()
			body.finalize()
			if _, err := body.getBody(); err == nil {
				t.Fatal("replay remained available after finalization")
			}
			if file != nil {
				if _, err := file.Stat(); err == nil {
					t.Fatal("spool file remained open after finalization")
				}
			}
		})
	}
}

func TestReplayBodyConfiguredMemoryLimit(t *testing.T) {
	body := newReplayBody(io.NopCloser(bytes.NewReader([]byte("larger than four bytes"))), 4)
	defer body.finalize()
	if _, err := io.ReadAll(body); err != nil {
		t.Fatalf("read body: %v", err)
	}
	if body.file == nil {
		t.Fatal("body did not use the configured memory limit")
	}
}

func TestReplayBodyUnreadClose(t *testing.T) {
	payload := []byte("retry after an unused connection")
	source := &trackedBody{Reader: bytes.NewReader(payload)}
	body := newReplayBody(source, defaultReplayMemoryBytes)
	if err := body.Close(); err != nil {
		t.Fatalf("close unused body: %v", err)
	}
	if source.closed {
		t.Fatal("closing an unused attempt closed the downstream body")
	}

	retry, err := body.getBody()
	if err != nil {
		t.Fatalf("get unused retry body: %v", err)
	}
	if retry != body {
		t.Fatal("unused retry did not reuse the original recording body")
	}
	got, err := io.ReadAll(retry)
	if err != nil {
		t.Fatalf("read retry: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("retry body = %q, want %q", got, payload)
	}
	body.finalize()
	if !source.closed {
		t.Fatal("finalization did not close the downstream body")
	}
}

func TestReplayBodyRejectsIncompleteCapture(t *testing.T) {
	t.Run("partial read", func(t *testing.T) {
		body := newReplayBody(io.NopCloser(bytes.NewReader([]byte("complete payload"))), defaultReplayMemoryBytes)
		if _, err := body.Read(make([]byte, 4)); err != nil {
			t.Fatalf("partial read: %v", err)
		}
		if _, err := body.getBody(); err == nil {
			t.Fatal("partial body was replayable")
		}
		body.finalize()
	})

	t.Run("source error", func(t *testing.T) {
		body := newReplayBody(io.NopCloser(&failingReader{}), defaultReplayMemoryBytes)
		if _, err := io.ReadAll(body); err == nil {
			t.Fatal("source error was not preserved")
		}
		if _, err := body.getBody(); err == nil {
			t.Fatal("body with a source error was replayable")
		}
		body.finalize()
	})
}

type failingReader struct {
	read bool
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.read {
		return 0, errors.New("source failed")
	}
	r.read = true
	return copy(p, "partial"), errors.New("source failed")
}

func testSizeName(size int) string {
	if size == 0 {
		return "empty"
	}
	if size > defaultReplayMemoryBytes {
		return "file"
	}
	return "memory"
}
