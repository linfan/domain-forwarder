package forwarder

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

const clientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

type h2Attempt struct {
	index int
	body  []byte
	err   error
}

func TestForwardRequestRetriesHTTP2GoAway(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	certificates := certServer.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	attempts := make(chan h2Attempt, 3)
	releaseFirst := make(chan struct{})
	acceptDone := make(chan struct{})
	var handlers sync.WaitGroup
	tlsConfig := &tls.Config{Certificates: certificates, NextProtos: []string{"h2"}}

	go func() {
		defer close(acceptDone)
		for index := 1; index <= 2; index++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handlers.Add(1)
			go func() {
				defer handlers.Done()
				defer conn.Close()
				body, err := serveH2Attempt(conn, tlsConfig, index)
				attempts <- h2Attempt{index: index, body: body, err: err}
				if index == 1 {
					<-releaseFirst
				}
			}()
		}
	}()
	t.Cleanup(func() {
		close(releaseFirst)
		_ = listener.Close()
		<-acceptDone
		handlers.Wait()
	})

	payload := bytes.Repeat([]byte("request-body-"), 2048)
	incoming := httptest.NewRequest(http.MethodPost, "http://proxy.invalid/exchange", io.NopCloser(bytes.NewReader(payload)))
	incoming.ContentLength = int64(len(payload))
	incoming.Header.Set("Content-Type", "application/octet-stream")
	response := httptest.NewRecorder()
	config := DefaultConfig()
	config.TLSClientConfig = &tls.Config{RootCAs: roots}
	config.RequestTimeout = 5 * time.Second
	config.ResponseHeaderTimeout = 5 * time.Second

	result, err := New(config).ForwardRequest(response, incoming, "https://"+listener.Addr().String()+"/exchange", nil)
	if err != nil {
		t.Fatalf("ForwardRequest: %v", err)
	}
	if result.StatusCode != http.StatusOK || response.Code != http.StatusOK {
		t.Fatalf("status = %d/%d, want 200", result.StatusCode, response.Code)
	}

	for i := 1; i <= 2; i++ {
		select {
		case attempt := <-attempts:
			if attempt.err != nil {
				t.Fatalf("upstream attempt %d: %v", attempt.index, attempt.err)
			}
			if attempt.index != i {
				t.Fatalf("attempt order = %d, want %d", attempt.index, i)
			}
			if !bytes.Equal(attempt.body, payload) {
				t.Fatalf("attempt %d body differed: got %d bytes, want %d", attempt.index, len(attempt.body), len(payload))
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for upstream attempt %d", i)
		}
	}
}

func serveH2Attempt(raw net.Conn, config *tls.Config, index int) ([]byte, error) {
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	conn := tls.Server(raw, config)
	if err := conn.Handshake(); err != nil {
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	if err := writeH2Frame(conn, 0x4, 0, 0, nil); err != nil {
		return nil, fmt.Errorf("write SETTINGS: %w", err)
	}
	preface := make([]byte, len(clientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return nil, fmt.Errorf("read client preface: %w", err)
	}
	if string(preface) != clientPreface {
		return nil, fmt.Errorf("invalid client preface %q", preface)
	}

	var body []byte
	var requestStream uint32
	for {
		frameType, flags, streamID, payload, err := readH2Frame(conn)
		if err != nil {
			return nil, fmt.Errorf("read frame: %w", err)
		}
		switch frameType {
		case 0x1:
			requestStream = streamID
		case 0x4:
			if flags&0x1 == 0 {
				if err := writeH2Frame(conn, 0x4, 0x1, 0, nil); err != nil {
					return nil, fmt.Errorf("acknowledge SETTINGS: %w", err)
				}
			}
		case 0x0:
			if streamID != requestStream {
				return nil, fmt.Errorf("DATA on stream %d, request stream %d", streamID, requestStream)
			}
			body = append(body, payload...)
			if flags&0x1 != 0 {
				if index == 1 {
					goAway := make([]byte, 8)
					if err := writeH2Frame(conn, 0x7, 0, 0, goAway); err != nil {
						return nil, fmt.Errorf("write GOAWAY: %w", err)
					}
				} else if err := writeH2Frame(conn, 0x1, 0x5, requestStream, []byte{0x88}); err != nil {
					return nil, fmt.Errorf("write response: %w", err)
				}
				return body, nil
			}
		}
	}
}

func readH2Frame(r io.Reader) (frameType byte, flags byte, streamID uint32, payload []byte, err error) {
	var header [9]byte
	if _, err = io.ReadFull(r, header[:]); err != nil {
		return
	}
	length := int(header[0])<<16 | int(header[1])<<8 | int(header[2])
	frameType = header[3]
	flags = header[4]
	streamID = binary.BigEndian.Uint32(header[5:9]) & 0x7fffffff
	payload = make([]byte, length)
	_, err = io.ReadFull(r, payload)
	return
}

func writeH2Frame(w io.Writer, frameType byte, flags byte, streamID uint32, payload []byte) error {
	header := []byte{
		byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload)),
		frameType, flags,
		0, 0, 0, 0,
	}
	binary.BigEndian.PutUint32(header[5:9], streamID&0x7fffffff)
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
