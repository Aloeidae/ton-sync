package store

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/Aloeidae/ton-sync/pkg/envelope"
)

type walFile struct {
	f *os.File
}

func openWAL(path string) (*walFile, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &walFile{f: f}, nil
}

func (w *walFile) appendOp(raw []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.f.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.f.Write(raw); err != nil {
		return err
	}
	return w.f.Sync()
}

func (w *walFile) close() error {
	return w.f.Close()
}

// AttachWAL replays any existing binary WAL frames into the store and persists all future admitted ops.
func (s *Store) AttachWAL(ctx context.Context, path string) (replayed int, err error) {
	w, err := openWAL(path)
	if err != nil {
		return 0, err
	}

	if _, err := w.f.Seek(0, io.SeekStart); err != nil {
		_ = w.close()
		return 0, err
	}

	var validOffset int64
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(w.f, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			_ = w.close()
			return replayed, err
		}
		frameLen := binary.BigEndian.Uint32(hdr[:])
		if frameLen == 0 || frameLen > envelope.MaxPayloadSize+4096 {
			break
		}
		raw := make([]byte, frameLen)
		if _, err := io.ReadFull(w.f, raw); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			_ = w.close()
			return replayed, err
		}
		validOffset += 4 + int64(frameLen)

		op, err := envelope.ParseAndVerify(raw)
		if err != nil {
			continue
		}
		status, err := s.Ingest(ctx, op)
		if err == nil && status == StatusAccepted {
			replayed++
		}
	}

	// Truncate any partial trailing frame from an unclean shutdown.
	if info, statErr := w.f.Stat(); statErr == nil && info.Size() > validOffset {
		_ = w.f.Truncate(validOffset)
	}
	if _, err := w.f.Seek(0, io.SeekEnd); err != nil {
		_ = w.close()
		return replayed, err
	}

	s.mu.Lock()
	s.wal = w
	s.mu.Unlock()
	return replayed, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wal != nil {
		err := s.wal.close()
		s.wal = nil
		return err
	}
	return nil
}
