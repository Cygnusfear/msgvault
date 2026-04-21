package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/wesm/msgvault/internal/config"
)

// attachmentTestEnv wires up a real on-disk attachments directory plus a
// mockStore whose single message has a real hash pointing at that blob.
// This covers the common happy path for the new attachment download
// endpoint without hitting SQLite.
type attachmentTestEnv struct {
	srv         *Server
	dataDir     string
	contentHash string
	blobData    []byte
}

func newAttachmentTestEnv(t *testing.T) *attachmentTestEnv {
	t.Helper()

	dataDir := t.TempDir()

	// Write a real attachment blob to AttachmentsDir/<hash[:2]>/<hash>
	blob := []byte("fake pdf contents for test")
	sum := sha256.Sum256(blob)
	contentHash := hex.EncodeToString(sum[:])

	attachmentsDir := filepath.Join(dataDir, "attachments", contentHash[:2])
	if err := os.MkdirAll(attachmentsDir, 0o755); err != nil {
		t.Fatalf("mkdir attachments: %v", err)
	}
	if err := os.WriteFile(filepath.Join(attachmentsDir, contentHash), blob, 0o644); err != nil {
		t.Fatalf("write blob: %v", err)
	}

	store := &mockStore{
		messages: []APIMessage{
			{
				ID:             1,
				Subject:        "Has Attachment",
				From:           "sender@example.com",
				To:             []string{"recipient@example.com"},
				SentAt:         time.Date(2024, 1, 15, 10, 30, 0, 0, time.UTC),
				Snippet:        "with a pdf",
				HasAttachments: true,
				Attachments: []APIAttachment{
					{
						ID:          42,
						Filename:    "invoice.pdf",
						MimeType:    "application/pdf",
						Size:        int64(len(blob)),
						ContentHash: contentHash,
					},
				},
			},
		},
		total: 1,
	}

	cfg := &config.Config{
		Data:   config.DataConfig{DataDir: dataDir},
		Server: config.ServerConfig{APIPort: 8080},
	}
	sched := newMockScheduler()
	srv := NewServer(cfg, store, sched, testLogger())

	return &attachmentTestEnv{
		srv:         srv,
		dataDir:     dataDir,
		contentHash: contentHash,
		blobData:    blob,
	}
}

func TestHandleGetAttachment_HappyPath(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/42/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200. body=%q", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/pdf" {
		t.Errorf("Content-Type = %q, want application/pdf", got)
	}
	if got := w.Header().Get("Content-Disposition"); !strings.Contains(got, `filename="invoice.pdf"`) {
		t.Errorf("Content-Disposition = %q, want filename=\"invoice.pdf\"", got)
	}
	if !bytes.Equal(w.Body.Bytes(), env.blobData) {
		t.Errorf("body mismatch:\n  got  %q\n  want %q", w.Body.Bytes(), env.blobData)
	}
}

func TestHandleGetAttachment_MessageNotFound(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/99999/attachments/1/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var resp ErrorResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if resp.Error != "not_found" {
		t.Errorf("error = %q, want not_found", resp.Error)
	}
}

func TestHandleGetAttachment_AttachmentNotFoundOnMessage(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/9999/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestHandleGetAttachment_InvalidMessageID(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/abc/attachments/1/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandleGetAttachment_InvalidAttachmentID(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/xyz/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestHandleGetAttachment_NoContentHash(t *testing.T) {
	env := newAttachmentTestEnv(t)
	// Replace attachment with one that has no content_hash
	mock := env.srv.store.(*mockStore)
	mock.messages[0].Attachments[0].ContentHash = ""

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/42/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var resp ErrorResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if resp.Error != "no_content_hash" {
		t.Errorf("error = %q, want no_content_hash", resp.Error)
	}
}

func TestHandleGetAttachment_MalformedContentHashRejected(t *testing.T) {
	env := newAttachmentTestEnv(t)
	mock := env.srv.store.(*mockStore)
	// A hash with the right length but invalid hex would be rejected by
	// ValidateContentHash. A literal path-traversal attempt uses chars
	// that would never pass validation, so we try one:
	mock.messages[0].Attachments[0].ContentHash = "../../../etc/passwd"

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/42/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500 (malformed hash should be rejected before filesystem access)", w.Code)
	}
}

func TestHandleGetAttachment_BlobMissingOnDisk(t *testing.T) {
	env := newAttachmentTestEnv(t)
	// Delete the on-disk blob but leave the DB metadata pointing at it.
	path := filepath.Join(env.dataDir, "attachments", env.contentHash[:2], env.contentHash)
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove blob: %v", err)
	}

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/42/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
	var resp ErrorResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode error: %v", err)
	}
	if resp.Error != "blob_missing" {
		t.Errorf("error = %q, want blob_missing", resp.Error)
	}
}

func TestHandleGetAttachment_ContentLengthHeaderWhenSizeKnown(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/42/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	gotLen := w.Header().Get("Content-Length")
	wantLen := "26" // len("fake pdf contents for test")
	if gotLen != wantLen {
		t.Errorf("Content-Length = %q, want %q", gotLen, wantLen)
	}
}

func TestHandleGetAttachment_FilenameSanitizationNoPathSeparators(t *testing.T) {
	env := newAttachmentTestEnv(t)
	mock := env.srv.store.(*mockStore)
	mock.messages[0].Attachments[0].Filename = "../../../evil.pdf"

	req := httptest.NewRequest("GET", "/api/v1/messages/1/attachments/42/content", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	disp := w.Header().Get("Content-Disposition")
	if strings.Contains(disp, "../") || strings.Contains(disp, "/") {
		t.Errorf("Content-Disposition leaks path separators: %q", disp)
	}
	if !strings.Contains(disp, "evil.pdf") {
		t.Errorf("Content-Disposition lost basename: %q", disp)
	}
}

// TestGetMessage_ReturnsContentHashForClients locks the public contract
// that /messages/{id} must include content_hash so clients can download
// attachments through the new endpoint without a second DB lookup.
func TestGetMessage_ReturnsContentHashForClients(t *testing.T) {
	env := newAttachmentTestEnv(t)

	req := httptest.NewRequest("GET", "/api/v1/messages/1", nil)
	w := httptest.NewRecorder()
	env.srv.Router().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var resp MessageDetail
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp.Attachments) != 1 {
		t.Fatalf("want 1 attachment, got %d", len(resp.Attachments))
	}
	att := resp.Attachments[0]
	if att.ID != 42 {
		t.Errorf("attachment.id = %d, want 42", att.ID)
	}
	if att.ContentHash != env.contentHash {
		t.Errorf("attachment.content_hash = %q, want %q", att.ContentHash, env.contentHash)
	}
}

// Discard is used so attachment streaming tests don't buffer megabytes in
// the recorder when we later add size stress tests. Tiny helper, not
// exported.
var _ = io.Discard
