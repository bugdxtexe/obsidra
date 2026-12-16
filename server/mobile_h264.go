package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sync"
	"time"
)

// h264Packet is one length-framed Annex-B Access Unit pushed to browser WebCodecs VideoDecoder.
// Wire format: [1 byte flags][4 bytes big-endian length][N bytes Annex-B NAL payload]
//
//	flags & 0x01 = keyframe (IDR, preceded by SPS+PPS)
//	flags & 0x02 = config packet (SPS+PPS only)
type h264Packet struct {
	Flags   byte
	Payload []byte
}

type mobileH264Stream struct {
	serial   string
	hub      *mobileH264Hub
	mu       sync.Mutex
	subs     map[chan h264Packet]struct{}
	sps      []byte
	pps      []byte
	lastIDR  []byte
	stopOnce sync.Once
	cancel   context.CancelFunc
}

type mobileH264Hub struct {
	mu      sync.Mutex
	streams map[string]*mobileH264Stream
}

var globalMobileH264 = &mobileH264Hub{streams: map[string]*mobileH264Stream{}}

func (h *mobileH264Hub) subscribe(serial string) (*mobileH264Stream, chan h264Packet) {
	ch := make(chan h264Packet, 48)
	h.mu.Lock()
	st := h.streams[serial]
	if st == nil {
		ctx, cancel := context.WithCancel(context.Background())
		st = &mobileH264Stream{
			serial: serial,
			hub:    h,
			subs:   map[chan h264Packet]struct{}{},
			cancel: cancel,
		}
		h.streams[serial] = st
		go st.run(ctx)
	}
	st.mu.Lock()
	st.subs[ch] = struct{}{}
	sps := append([]byte(nil), st.sps...)
	pps := append([]byte(nil), st.pps...)
	idr := append([]byte(nil), st.lastIDR...)
	st.mu.Unlock()
	h.mu.Unlock()

	// Seed late joiners immediately with SPS+PPS + latest IDR so WebCodecs renders instantly.
	if len(sps) > 0 && len(pps) > 0 {
		cfg := append(append([]byte(nil), sps...), pps...)
		select {
		case ch <- h264Packet{Flags: 0x02, Payload: cfg}:
		default:
		}
		if len(idr) > 0 {
			kf := append(cfg, idr...)
			select {
			case ch <- h264Packet{Flags: 0x01, Payload: kf}:
			default:
			}
		}
	}
	return st, ch
}

func (h *mobileH264Hub) unsubscribe(serial string, ch chan h264Packet) {
	h.mu.Lock()
	st := h.streams[serial]
	if st != nil {
		st.mu.Lock()
		delete(st.subs, ch)
		empty := len(st.subs) == 0
		st.mu.Unlock()
		if empty {
			delete(h.streams, serial)
			st.stopOnce.Do(st.cancel)
		}
	}
	h.mu.Unlock()
}

func (h *mobileH264Hub) activeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

func computeH264StreamSize(origW, origH, maxWidth int) (int, int) {
	if origW <= 0 || origH <= 0 {
		return 544, 1184
	}
	w, h := origW, origH
	if maxWidth > 0 && w > maxWidth {
		h = (origH * maxWidth) / origW
		w = maxWidth
	}
	// MediaCodec requires dimensions divisible by 16 for broad hardware encoder compatibility.
	w = max(16, (w/16)*16)
	h = max(16, (h/16)*16)
	return w, h
}

func (st *mobileH264Stream) broadcast(pkt h264Packet) {
	st.mu.Lock()
	defer st.mu.Unlock()
	for ch := range st.subs {
		select {
		case ch <- pkt:
		default:
			// Keep latency bounded: drop oldest queued delta frame if viewer is slow.
			if pkt.Flags&0x01 != 0 || pkt.Flags&0x02 != 0 {
				select {
				case <-ch:
				default:
				}
				select {
				case ch <- pkt:
				default:
				}
			}
		}
	}
}

func (st *mobileH264Stream) handleNAL(nal []byte) {
	if len(nal) < 5 {
		return
	}
	// Strip 3- or 4-byte Annex-B start code to inspect NAL unit type.
	hdrIdx := 4
	if nal[0] == 0 && nal[1] == 0 && nal[2] == 1 {
		hdrIdx = 3
	}
	if hdrIdx >= len(nal) {
		return
	}
	nalType := nal[hdrIdx] & 0x1f
	// Normalize to 4-byte start code 00 00 00 01 for clean WebCodecs Annex-B parsing.
	norm := make([]byte, 4+len(nal)-hdrIdx)
	norm[3] = 1
	copy(norm[4:], nal[hdrIdx:])

	switch nalType {
	case 7: // SPS
		st.mu.Lock()
		st.sps = norm
		pps := append([]byte(nil), st.pps...)
		st.mu.Unlock()
		if len(pps) > 0 {
			cfg := append(append([]byte(nil), norm...), pps...)
			st.broadcast(h264Packet{Flags: 0x02, Payload: cfg})
		}
	case 8: // PPS
		st.mu.Lock()
		st.pps = norm
		sps := append([]byte(nil), st.sps...)
		st.mu.Unlock()
		if len(sps) > 0 {
			cfg := append(sps, norm...)
			st.broadcast(h264Packet{Flags: 0x02, Payload: cfg})
		}
	case 5: // IDR keyframe
		st.mu.Lock()
		st.lastIDR = norm
		sps := append([]byte(nil), st.sps...)
		pps := append([]byte(nil), st.pps...)
		st.mu.Unlock()
		if len(sps) > 0 && len(pps) > 0 {
			kf := make([]byte, 0, len(sps)+len(pps)+len(norm))
			kf = append(kf, sps...)
			kf = append(kf, pps...)
			kf = append(kf, norm...)
			st.broadcast(h264Packet{Flags: 0x01, Payload: kf})
		}
	case 1: // Non-IDR slice (P-frame)
		st.broadcast(h264Packet{Flags: 0x00, Payload: norm})
	}
}

const maxAnnexBBufferBytes = 4 << 20

// annexBParser splits a streaming H.264 Annex-B byte feed into complete NAL units.
type annexBParser struct {
	buf   []byte
	onNAL func([]byte)
}

func (p *annexBParser) write(chunk []byte) {
	p.buf = append(p.buf, chunk...)
	// Keep scanning for start codes (00 00 00 01 or 00 00 01).
	for {
		first := findStartCode(p.buf, 0)
		if first < 0 {
			// Preserve up to 3 trailing bytes that could start a split start code.
			if len(p.buf) > 3 {
				p.buf = append(p.buf[:0], p.buf[len(p.buf)-3:]...)
			}
			return
		}
		if first > 0 {
			p.buf = p.buf[first:]
		}
		scLen := 3
		if len(p.buf) >= 4 && p.buf[0] == 0 && p.buf[1] == 0 && p.buf[2] == 0 && p.buf[3] == 1 {
			scLen = 4
		}
		next := findStartCode(p.buf, scLen)
		if next < 0 {
			if len(p.buf) > maxAnnexBBufferBytes {
				// Drop malformed non-Annex-B accumulation, keeping up to 3 trailing
				// bytes so a split start code on the next chunk is still recognized.
				p.buf = append(p.buf[:0], p.buf[len(p.buf)-3:]...)
			}
			return
		}
		nal := append([]byte(nil), p.buf[:next]...)
		p.buf = p.buf[next:]
		p.onNAL(nal)
	}
}

func (p *annexBParser) flush() {
	if len(p.buf) >= 5 && findStartCode(p.buf, 0) == 0 {
		p.onNAL(append([]byte(nil), p.buf...))
	}
	p.buf = nil
}

func findStartCode(b []byte, from int) int {
	for i := from; i+2 < len(b); i++ {
		if b[i] == 0 && b[i+1] == 0 {
			if b[i+2] == 1 {
				return i
			}
			if i+3 < len(b) && b[i+2] == 0 && b[i+3] == 1 {
				return i
			}
		}
	}
	return -1
}

func (st *mobileH264Stream) run(ctx context.Context) {
	adbBin, err := exec.LookPath("adb")
	if err != nil {
		return
	}
	wmRaw, _ := runADBQuick(ctx, adbBin, 6*time.Second, "-s", st.serial, "shell", "wm", "size")
	origW, origH := parseWMSize(wmRaw)
	w, h := computeH264StreamSize(origW, origH, 544)
	sizeArg := fmt.Sprintf("%dx%d", w, h)

	for ctx.Err() == nil {
		cmdCtx, cancel := context.WithCancel(ctx)
		cmd := exec.CommandContext(cmdCtx, adbBin, "-s", st.serial, "exec-out",
			"screenrecord", "--output-format=h264", "--bit-rate", "1600000", "--size", sizeArg, "--time-limit", "180", "-")
		stdout, perr := cmd.StdoutPipe()
		if perr != nil {
			cancel()
			return
		}
		if serr := cmd.Start(); serr != nil {
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-time.After(1 * time.Second):
				continue
			}
		}

		parser := &annexBParser{onNAL: st.handleNAL}
		reader := bufio.NewReaderSize(stdout, 32*1024)
		chunkCh := make(chan []byte, 16)
		doneRead := make(chan struct{})
		go func() {
			defer close(doneRead)
			buf := make([]byte, 16*1024)
			for {
				n, rerr := reader.Read(buf)
				if n > 0 {
					cp := append([]byte(nil), buf[:n]...)
					select {
					case chunkCh <- cp:
					case <-cmdCtx.Done():
						return
					}
				}
				if rerr != nil {
					return
				}
			}
		}()

		// Flush any complete trailing NAL (especially the initial IDR on a static screen)
		// after 60ms of stdout silence so viewers render immediately instead of waiting for motion.
		idleTimer := time.NewTimer(time.Hour)
		idleTimer.Stop()
		readOpen := true
		for readOpen {
			select {
			case <-cmdCtx.Done():
				readOpen = false
			case <-doneRead:
				// Drain any queued chunks before flushing.
				for {
					select {
					case c := <-chunkCh:
						parser.write(c)
					default:
						goto drained
					}
				}
			drained:
				readOpen = false
			case c := <-chunkCh:
				parser.write(c)
				if !idleTimer.Stop() {
					select {
					case <-idleTimer.C:
					default:
					}
				}
				idleTimer.Reset(60 * time.Millisecond)
			case <-idleTimer.C:
				parser.flush()
			}
		}
		idleTimer.Stop()
		parser.flush()
		_ = cmd.Wait()
		cancel()

		// Brief pause before seamlessly restarting after 180s screenrecord limit.
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func encodeH264FramePacket(pkt h264Packet) []byte {
	out := make([]byte, 5+len(pkt.Payload))
	out[0] = pkt.Flags
	binary.BigEndian.PutUint32(out[1:5], uint32(len(pkt.Payload)))
	copy(out[5:], pkt.Payload)
	return out
}

func (s *Server) mobileDeviceH264Stream(w http.ResponseWriter, r *http.Request) {
	serial, err := verifyActiveADBSerial(r.Context(), r.URL.Query().Get("serial"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	_, ch := globalMobileH264.subscribe(serial)
	defer globalMobileH264.unsubscribe(serial, ch)

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case pkt := <-ch:
			if len(pkt.Payload) == 0 {
				continue
			}
			frame := encodeH264FramePacket(pkt)
			if _, werr := w.Write(frame); werr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// Keep bytes import used cleanly for future binary helpers.
var _ = bytes.Index
var _ = io.EOF
