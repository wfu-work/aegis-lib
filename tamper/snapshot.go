package tamper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"

	"aegis-lib/protocol"
)

type SnapshotOptions struct {
	Root        string
	AgentID     string
	WithHash    bool
	MaxFileSize int64
}

func BuildSnapshot(ctx context.Context, opts SnapshotOptions) (*protocol.FileSnapshot, error) {
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = 20 * 1024 * 1024
	}
	snapshot := &protocol.FileSnapshot{
		Type:      protocol.MessageTypeFileSnapshot,
		AgentID:   opts.AgentID,
		Timestamp: time.Now(),
		Root:      opts.Root,
	}
	err := filepath.WalkDir(opts.Root, func(path string, d os.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		record := protocol.FileRecord{Path: path}
		if err != nil {
			record.ScanError = err.Error()
			snapshot.Files = append(snapshot.Files, record)
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil {
			record.ScanError = statErr.Error()
			snapshot.Files = append(snapshot.Files, record)
			return nil
		}
		record.Size = info.Size()
		record.Mode = info.Mode().String()
		record.ModTime = info.ModTime()
		record.IsDir = d.IsDir()
		if opts.WithHash && !d.IsDir() && info.Size() <= opts.MaxFileSize {
			if sum, hashErr := SHA256File(path); hashErr == nil {
				record.SHA256 = sum
			} else {
				record.ScanError = hashErr.Error()
			}
		}
		snapshot.Files = append(snapshot.Files, record)
		return nil
	})
	if err != nil {
		snapshot.Error = err.Error()
		return snapshot, err
	}
	return snapshot, nil
}

func SHA256File(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
