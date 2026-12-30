package browser

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"obsidra/db"
)

// pngSignature is the eight-byte PNG magic every PNG file starts with.
var pngSignature = []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}

// Artifact is the provenance-complete record of one piece of captured
// evidence. Bytes live under the lease's protected artifact root; this
// record is what the rest of the system sees, so it carries the full chain
// from the browser action back to the task and its intent node. The Source
// map describes where the bytes came from; it never carries session
// secrets.
type Artifact struct {
	// SHA256 is the hex digest of the artifact bytes; the file name is
	// derived from it, so content is always addressable.
	SHA256 string `json:"sha256"`
	// MIME is the sniffed or protocol-provided content type.
	MIME string `json:"mime"`
	// Path is where the bytes live under the lease's artifact root.
	Path string `json:"path"`
	// Width and Height are pixel dimensions for image artifacts.
	Width  int64 `json:"width,omitempty"`
	Height int64 `json:"height,omitempty"`
	// Duration is milliseconds for time-based artifacts.
	Duration int64 `json:"duration,omitempty"`
	// LeaseID and TaskID anchor the artifact to its lease and task.
	LeaseID int64 `json:"lease_id"`
	TaskID  int64 `json:"task_id"`
	// IntentID optionally anchors the artifact to the intent node that
	// produced it. It is nullable: an artifact with no intent (or a zero
	// id) carries nil, never a false reference to intent 0.
	IntentID *int64 `json:"intent_id,omitempty"`
	// FindingID optionally anchors the artifact to a finding.
	FindingID *int64 `json:"finding_id,omitempty"`
	// Source describes the capture origin (backend name, kind, mime).
	Source map[string]any `json:"source,omitempty"`
	// CreatedAt is when the bytes were captured, UTC.
	CreatedAt time.Time `json:"created_at"`
}

// artifactProvenance derives an artifact's lease provenance. Optional ids
// are nullable by design (plan resolution 6): a nil or zero id normalizes to
// nil so a missing intent never decodes as a reference to intent 0.
func artifactProvenance(lease db.BrowserLease) (leaseID, taskID int64, intentID, findingID *int64) {
	return lease.ID, lease.TaskID, nullableArtifactID(lease.IntentID), nullableArtifactID(lease.FindingID)
}

func nullableArtifactID(id *int64) *int64 {
	if id == nil || *id <= 0 {
		return nil
	}
	return id
}

// screenshotArtifact builds the artifact record for a captured PNG whose
// bytes were just written under the lease's evidence directory.
func screenshotArtifact(lease db.BrowserLease, backendName, path, sha string, width, height int64) Artifact {
	leaseID, taskID, intentID, findingID := artifactProvenance(lease)
	return Artifact{
		SHA256:    sha,
		MIME:      "image/png",
		Path:      path,
		Width:     width,
		Height:    height,
		LeaseID:   leaseID,
		TaskID:    taskID,
		IntentID:  intentID,
		FindingID: findingID,
		Source:    map[string]any{"backend": backendName, "kind": "screenshot", "mime": "image/png", "engine": lease.Engine},
		CreatedAt: time.Now().UTC(),
	}
}

// sha256Sum hashes data; %x on the returned array renders the hex digest.
func sha256Sum(data []byte) [sha256.Size]byte {
	return sha256.Sum256(data)
}

// writeArtifactBytes stores evidence bytes under the lease's protected
// evidence directory (0700 directory, 0600 file) and returns their absolute
// path and hex digest. The caller names the file, conventionally embedding
// the digest prefix so the stored name is content-addressed.
func writeArtifactBytes(root, name string, data []byte) (path, sha string, err error) {
	dir := filepath.Join(root, "evidence")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("browser artifact: create evidence directory: %w", err)
	}
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", "", fmt.Errorf("browser artifact: write %s: %w", name, err)
	}
	sum := sha256Sum(data)
	return path, hex.EncodeToString(sum[:]), nil
}

// pngDimensions reads the width and height out of a PNG's IHDR chunk
// without pulling in an image decoder. A file that is not a PNG, or is too
// short to carry the header, is an error.
func pngDimensions(data []byte) (width, height int64, err error) {
	if len(data) < 24 {
		return 0, 0, errors.New("browser artifact: png is too short for an IHDR header")
	}
	if string(data[:8]) != string(pngSignature) {
		return 0, 0, errors.New("browser artifact: bytes are not a png")
	}
	if string(data[12:16]) != "IHDR" {
		return 0, 0, errors.New("browser artifact: png first chunk is not IHDR")
	}
	width = int64(uint32(data[16])<<24 | uint32(data[17])<<16 | uint32(data[18])<<8 | uint32(data[19]))
	height = int64(uint32(data[20])<<24 | uint32(data[21])<<16 | uint32(data[22])<<8 | uint32(data[23]))
	if width <= 0 || height <= 0 {
		return 0, 0, errors.New("browser artifact: png reports a zero dimension")
	}
	return width, height, nil
}

// ImageDimensions sniffs a supported live-view image format and returns its
// pixel dimensions. It is used by non-CDP live-view adapters that receive
// screenshot bytes from another browser surface.
func ImageDimensions(data []byte) (width, height int64, mime string, err error) {
	if len(data) >= len(pngSignature) && string(data[:len(pngSignature)]) == string(pngSignature) {
		w, h, e := pngDimensions(data)
		return w, h, "image/png", e
	}
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
		w, h, e := jpegDimensions(data)
		return w, h, "image/jpeg", e
	}
	return 0, 0, "", errors.New("browser artifact: unsupported image format")
}

// jpegDimensions reads the frame dimensions from the first JPEG SOF marker
// without decoding pixel data. Live viewport frames use JPEG so a 6-8 fps
// stream stays far smaller than PNG.
func jpegDimensions(data []byte) (width, height int64, err error) {
	if len(data) < 4 || data[0] != 0xFF || data[1] != 0xD8 {
		return 0, 0, errors.New("browser artifact: bytes are not a jpeg")
	}
	i := 2
	for i+1 < len(data) {
		if data[i] != 0xFF {
			i++
			continue
		}
		for i < len(data) && data[i] == 0xFF {
			i++
		}
		if i >= len(data) {
			break
		}
		marker := data[i]
		i++
		switch marker {
		case 0xD8, 0xD9, 0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7:
			continue
		case 0xDA:
			return 0, 0, errors.New("browser artifact: jpeg has no SOF marker")
		}
		if i+2 > len(data) {
			break
		}
		segmentLen := int(data[i])<<8 | int(data[i+1])
		if segmentLen < 2 || i+segmentLen > len(data) {
			return 0, 0, errors.New("browser artifact: jpeg segment is truncated")
		}
		isSOF := (marker >= 0xC0 && marker <= 0xC3) ||
			(marker >= 0xC5 && marker <= 0xC7) ||
			(marker >= 0xC9 && marker <= 0xCB) ||
			(marker >= 0xCD && marker <= 0xCF)
		if isSOF {
			if segmentLen < 7 {
				return 0, 0, errors.New("browser artifact: jpeg SOF segment is too short")
			}
			height = int64(data[i+3])<<8 | int64(data[i+4])
			width = int64(data[i+5])<<8 | int64(data[i+6])
			if width <= 0 || height <= 0 {
				return 0, 0, errors.New("browser artifact: jpeg reports a zero dimension")
			}
			return width, height, nil
		}
		i += segmentLen
	}
	return 0, 0, errors.New("browser artifact: jpeg has no SOF marker")
}
