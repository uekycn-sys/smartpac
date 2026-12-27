package proxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxSavedImageBytes = 20 * 1024 * 1024
	imageSaveQueueSize = 128
)

type imageSaveJob struct {
	baseDir         string
	host            string
	ext             string
	contentEncoding string
	minBytes        int
	raw             []byte
}

var imageSaveCh = make(chan imageSaveJob, imageSaveQueueSize)

func init() {
	go imageSaveWorker()
}

func imageSaveWorker() {
	for job := range imageSaveCh {
		_ = persistImageJob(job)
	}
}

func imageExtFromContentType(ct string) (string, bool) {
	mime := strings.ToLower(strings.TrimSpace(ct))
	if idx := strings.IndexByte(mime, ';'); idx >= 0 {
		mime = strings.TrimSpace(mime[:idx])
	}
	switch mime {
	case "image/jpeg", "image/jpg":
		return ".jpg", true
	case "image/png":
		return ".png", true
	case "image/webp":
		return ".webp", true
	case "image/gif":
		return ".gif", true
	case "image/avif":
		return ".avif", true
	case "image/bmp":
		return ".bmp", true
	case "image/x-icon", "image/vnd.microsoft.icon":
		return ".ico", true
	case "image/tiff":
		return ".tif", true
	default:
		return "", false
	}
}

func enqueueImageSave(baseDir, host, ext, contentEncoding string, minKB int, raw []byte) {
	dir := strings.TrimSpace(baseDir)
	if dir == "" || ext == "" || len(raw) == 0 {
		return
	}
	minBytes := 0
	if minKB > 0 {
		minBytes = minKB * 1024
	}
	job := imageSaveJob{
		baseDir:         dir,
		host:            sanitizeHostDir(host),
		ext:             ext,
		contentEncoding: strings.ToLower(strings.TrimSpace(contentEncoding)),
		minBytes:        minBytes,
		raw:             raw,
	}
	select {
	case imageSaveCh <- job:
	default:
		// 队列满时直接丢弃，避免阻塞代理转发。
	}
}

func persistImageJob(job imageSaveJob) error {
	data, err := decodeImageBytes(job.raw, job.contentEncoding)
	if err != nil {
		return err
	}
	if (job.minBytes > 0 && len(data) < job.minBytes) || len(data) > maxSavedImageBytes {
		return nil
	}
	sum := sha256.Sum256(data)
	name := hex.EncodeToString(sum[:])[:12] + job.ext
	dateDir := time.Now().Format("2006-01-02")
	targetDir := filepath.Join(job.baseDir, job.host, dateDir)
	targetPath := filepath.Join(targetDir, name)
	if _, err := os.Stat(targetPath); err == nil {
		return nil
	}
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(targetDir, ".img-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func decodeImageBytes(raw []byte, encoding string) ([]byte, error) {
	switch encoding {
	case "", "identity":
		return raw, nil
	case "gzip":
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		return io.ReadAll(io.LimitReader(gz, maxSavedImageBytes+1))
	case "deflate":
		zr, err := zlib.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return io.ReadAll(io.LimitReader(zr, maxSavedImageBytes+1))
	default:
		return raw, nil
	}
}

func sanitizeHostDir(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return "unknown"
	}
	var b strings.Builder
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	res := strings.Trim(b.String(), "._")
	if res == "" {
		return "unknown"
	}
	return res
}

type boundedCaptureBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedCaptureBuffer) Write(p []byte) (int, error) {
	if !b.overflow {
		if b.buf.Len()+len(p) <= b.limit {
			_, _ = b.buf.Write(p)
		} else {
			b.overflow = true
			b.buf.Reset()
		}
	}
	return len(p), nil
}