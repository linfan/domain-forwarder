package forwarder

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
)

const defaultReplayMemoryBytes = 256 << 10

var errReplayUnavailable = errors.New("request body is not replayable")

type replayBody struct {
	src         io.ReadCloser
	memoryLimit int

	mu           sync.Mutex
	started      bool
	attemptClose bool
	sourceClosed bool
	complete     bool
	finalized    bool
	captureErr   error
	memory       []byte
	file         *os.File
	size         int64
}

func newReplayBody(src io.ReadCloser, memoryLimit int) *replayBody {
	return &replayBody{src: src, memoryLimit: memoryLimit}
}

func (b *replayBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.finalized || b.attemptClose {
		b.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	b.started = true
	b.mu.Unlock()

	n, readErr := b.src.Read(p)
	if n > 0 {
		b.record(p[:n])
	}
	if readErr == io.EOF {
		b.mu.Lock()
		b.complete = b.captureErr == nil
		b.mu.Unlock()
	}
	return n, readErr
}

func (b *replayBody) Close() error {
	b.mu.Lock()
	if b.finalized || b.attemptClose {
		b.mu.Unlock()
		return nil
	}
	b.attemptClose = true
	started := b.started
	closeSource := started && !b.sourceClosed
	if closeSource {
		b.sourceClosed = true
	}
	b.mu.Unlock()

	// HTTP/2 can close an unused body and then ask GetBody for the retry. Closing
	// the downstream body here would make that retry impossible and break mirroring.
	if !closeSource {
		return nil
	}
	return b.src.Close()
}

func (b *replayBody) getBody() (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.finalized {
		return nil, fmt.Errorf("%w: forwarding finished", errReplayUnavailable)
	}
	if b.complete {
		if b.file != nil {
			return io.NopCloser(io.NewSectionReader(b.file, 0, b.size)), nil
		}
		return io.NopCloser(bytes.NewReader(b.memory)), nil
	}
	if !b.started {
		b.attemptClose = false
		return b, nil
	}
	if b.captureErr != nil {
		return nil, fmt.Errorf("%w: %v", errReplayUnavailable, b.captureErr)
	}
	return nil, fmt.Errorf("%w: source was not read to EOF", errReplayUnavailable)
}

func (b *replayBody) record(p []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.finalized || b.captureErr != nil {
		return
	}
	if b.file != nil {
		b.writeToFile(p)
		return
	}
	if len(b.memory)+len(p) <= b.memoryLimit {
		b.memory = append(b.memory, p...)
		b.size = int64(len(b.memory))
		return
	}

	file, err := os.CreateTemp("", "domain-forwarder-replay-*")
	if err != nil {
		b.captureErr = err
		return
	}
	b.file = file
	// Unlink immediately so replay data has no filesystem pathname.
	if err := os.Remove(file.Name()); err != nil {
		_ = file.Close()
		b.file = nil
		b.captureErr = err
		return
	}
	prefix := b.memory
	b.memory = nil
	b.size = 0
	b.writeToFile(prefix)
	b.writeToFile(p)
}

func (b *replayBody) writeToFile(p []byte) {
	for len(p) > 0 && b.captureErr == nil {
		n, err := b.file.Write(p)
		b.size += int64(n)
		if err != nil {
			b.captureErr = err
			return
		}
		if n == 0 {
			b.captureErr = io.ErrShortWrite
			return
		}
		p = p[n:]
	}
}

func (b *replayBody) finalize() {
	b.mu.Lock()
	if b.finalized {
		b.mu.Unlock()
		return
	}
	b.finalized = true
	b.attemptClose = true
	closeSource := !b.sourceClosed
	b.sourceClosed = true
	file := b.file
	b.file = nil
	b.memory = nil
	b.mu.Unlock()

	if closeSource {
		_ = b.src.Close()
	}
	if file != nil {
		_ = file.Close()
	}
}
