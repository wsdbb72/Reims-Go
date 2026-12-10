//go:build windows

package ocr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// C ABI mirrors upstream RapidAI/RapidOcrOnnx@675e73fe4c8b9e1d0be558bb5959a1b37696ed90
// include/OcrLiteCApi.h (lines 27-79) and src/OcrLiteCApi.cpp (lines 12-160), Apache-2.0:
//
//	typedef struct __ocr_param {
//	    int padding; int maxSideLen; float boxScoreThresh; float boxThresh;
//	    float unClipRatio; int doAngle; int mostAngle;
//	} OCR_PARAM;
//	typedef struct { double x; double y; } OCR_POINT;
//	typedef struct { uint8_t *data; int type; int channels; int width; int height; long dataLength; } OCR_INPUT;
//	typedef struct {
//	    OCR_POINT *boxPoint; float boxScore; int angleIndex; float angleScore;
//	    double angleTime; uint8_t *text; float *charScores;
//	    unsigned long long charScoresLength; unsigned long long boxPointLength;
//	    unsigned long long textLength; double crnnTime; double blockTime;
//	} TEXT_BLOCK;
//	typedef struct { double dbNetTime; TEXT_BLOCK *textBlocks; unsigned long long textBlocksLength; double detectTime; } OCR_RESULT;
//	OCR_HANDLE OcrInit(const char *szDetModel, const char *szClsModel, const char *szRecModel, const char *szKeyPath, int nThreads);
//	OCR_BOOL   OcrDetectInput(OCR_HANDLE handle, OCR_INPUT *input, OCR_PARAM *pParam, OCR_RESULT *ocrResult);
//	OCR_BOOL   OcrFreeResult(OCR_RESULT *result);
//	void       OcrDestroy(OCR_HANDLE handle);
type rapidOCRParam struct {
	Padding        int32
	MaxSideLen     int32
	BoxScoreThresh float32
	BoxThresh      float32
	UnClipRatio    float32
	DoAngle        int32
	MostAngle      int32
}

type rapidOCRPoint struct {
	X float64
	Y float64
}

// rapidOCRInput matches Windows x64 LLP64 OCR_INPUT (`long` is 32-bit int32).
type rapidOCRInput struct {
	Data       *byte
	Type       int32 // 0 = raw bitmap, 1 = encoded image bytes (PNG/JPEG)
	Channels   int32 // for type==1: >=3 decodes as color, <3 decodes as grayscale
	Width      int32
	Height     int32
	DataLength int32
	_          int32 // tail alignment padding for 8-byte struct alignment
}

type rapidOCRTextBlock struct {
	BoxPoint         *rapidOCRPoint
	BoxScore         float32
	AngleIndex       int32
	AngleScore       float32
	_                int32 // 4-byte padding before 8-byte double AngleTime
	AngleTime        float64
	Text             *byte
	CharScores       *float32
	CharScoresLength uint64
	BoxPointLength   uint64
	TextLength       uint64
	CrnnTime         float64
	BlockTime        float64
}

type rapidOCRResult struct {
	DBNetTime        float64
	TextBlocks       *rapidOCRTextBlock
	TextBlocksLength uint64
	DetectTime       float64
}

// RapidOCREngine loads Apache-2.0 RapidOcrOnnx.dll via LoadLibraryEx with
// LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR (CGO_ENABLED=0, never mutating global DLL
// search paths of the host process) and guards all calls with a mutex.
type RapidOCREngine struct {
	mu          sync.Mutex
	closed      bool
	dll         *windows.DLL
	handle      uintptr
	procInit    *windows.Proc
	procDetect  *windows.Proc
	procFree    *windows.Proc
	procDestroy *windows.Proc
}

// NewRapidOCREngine initializes RapidOcrOnnx.dll and PP-OCRv4 mobile models
// from <dataDir>/ocr/.
func NewRapidOCREngine(dataDir string) (*RapidOCREngine, error) {
	ocrDir := filepath.Join(strings.TrimSpace(dataDir), "ocr")
	unlockDir := lockRapidOCRDir(ocrDir)
	defer unlockDir()

	paths, err := resolveRapidOCRPathsLocked(dataDir)
	if err != nil {
		return nil, err
	}
	dllPath, absErr := filepath.Abs(paths.DLL)
	if absErr != nil {
		return nil, fmt.Errorf("resolve RapidOcrOnnx.dll path: %w", absErr)
	}
	// Resolve optional onnxruntime.dll alongside RapidOcrOnnx.dll without mutating process-wide SetDllDirectory.
	dllHandle, err := windows.LoadLibraryEx(dllPath, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)
	if err != nil {
		return nil, fmt.Errorf("load RapidOcrOnnx.dll: %w", err)
	}
	dll := &windows.DLL{Name: paths.DLL, Handle: dllHandle}
	procInit, err := dll.FindProc("OcrInit")
	if err != nil {
		_ = dll.Release()
		return nil, fmt.Errorf("RapidOcrOnnx.dll missing export OcrInit: %w", err)
	}
	procDetect, err := dll.FindProc("OcrDetectInput")
	if err != nil {
		_ = dll.Release()
		return nil, fmt.Errorf("RapidOcrOnnx.dll missing export OcrDetectInput: %w", err)
	}
	procFree, err := dll.FindProc("OcrFreeResult")
	if err != nil {
		_ = dll.Release()
		return nil, fmt.Errorf("RapidOcrOnnx.dll missing export OcrFreeResult: %w", err)
	}
	procDestroy, err := dll.FindProc("OcrDestroy")
	if err != nil {
		_ = dll.Release()
		return nil, fmt.Errorf("RapidOcrOnnx.dll missing export OcrDestroy: %w", err)
	}

	detB := cStringBytes(paths.DetModel)
	clsPath := ""
	if st, err := os.Stat(paths.ClsModel); err == nil && !st.IsDir() && st.Size() > 0 {
		clsPath = paths.ClsModel
	}
	clsB := cStringBytes(clsPath)
	recB := cStringBytes(paths.RecModel)
	keysB := cStringBytes(paths.KeysPath)
	handle, _, callErr := procInit.Call(
		uintptr(unsafe.Pointer(&detB[0])),
		uintptr(unsafe.Pointer(&clsB[0])),
		uintptr(unsafe.Pointer(&recB[0])),
		uintptr(unsafe.Pointer(&keysB[0])),
		uintptr(int32(4)),
	)
	runtime.KeepAlive(detB)
	runtime.KeepAlive(clsB)
	runtime.KeepAlive(recB)
	runtime.KeepAlive(keysB)
	if handle == 0 {
		_ = dll.Release()
		return nil, fmt.Errorf("OcrInit returned null handle: %v", callErr)
	}
	return &RapidOCREngine{
		dll:         dll,
		handle:      handle,
		procInit:    procInit,
		procDetect:  procDetect,
		procFree:    procFree,
		procDestroy: procDestroy,
	}, nil
}

func (e *RapidOCREngine) Name() string      { return "rapidocr" }
func (e *RapidOCREngine) MaxDimension() int { return 4096 }

func (e *RapidOCREngine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.handle != 0 && e.procDestroy != nil {
		_, _, _ = e.procDestroy.Call(e.handle)
		e.handle = 0
	}
	if e.dll != nil {
		_ = e.dll.Release()
		e.dll = nil
	}
	return nil
}

func (e *RapidOCREngine) Recognize(ctx context.Context, img image.Image) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if img == nil {
		return Result{}, errors.New("rapidocr: nil image")
	}
	bounds := img.Bounds()
	if bounds.Empty() {
		return Result{}, errors.New("rapidocr: empty image")
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		return Result{}, fmt.Errorf("rapidocr encode png: %w", err)
	}
	raw := pngBuf.Bytes()
	if len(raw) == 0 || len(raw) > math.MaxInt32 {
		return Result{}, errors.New("rapidocr: invalid encoded image length")
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || e.handle == 0 {
		return Result{}, errors.New("rapidocr: engine is closed")
	}
	param := rapidOCRParam{
		Padding:        50,
		MaxSideLen:     1024,
		BoxScoreThresh: 0.5,
		BoxThresh:      0.3,
		UnClipRatio:    1.6,
		DoAngle:        0,
		MostAngle:      0,
	}
	input := rapidOCRInput{
		Data:       &raw[0],
		Type:       1, // encoded image bytes (PNG)
		Channels:   3,
		Width:      int32(bounds.Dx()),
		Height:     int32(bounds.Dy()),
		DataLength: int32(len(raw)),
	}
	var res rapidOCRResult
	ok, _, _ := e.procDetect.Call(
		e.handle,
		uintptr(unsafe.Pointer(&input)),
		uintptr(unsafe.Pointer(&param)),
		uintptr(unsafe.Pointer(&res)),
	)
	runtime.KeepAlive(raw)
	runtime.KeepAlive(&input)
	runtime.KeepAlive(&param)
	defer func() {
		if res.TextBlocks != nil && res.TextBlocksLength > 0 {
			_, _, _ = e.procFree.Call(uintptr(unsafe.Pointer(&res)))
		}
	}()
	// OCR_BOOL is typedef char (1 byte in AL on x64 Windows; ignore upper 56 bits).
	if byte(ok) == 0 {
		// Upstream OcrDetectInput returns FALSE when result.strRes is empty
		// (no text found in image) after handle & input checks succeed.
		return Result{Backend: "rapidocr"}, nil
	}
	if res.TextBlocksLength > 0 && res.TextBlocks == nil {
		return Result{}, fmt.Errorf("rapidocr: OcrDetectInput returned null textBlocks with length %d", res.TextBlocksLength)
	}
	return extractRapidOCRResult(&res), nil
}

func cStringBytes(s string) []byte {
	return append([]byte(s), 0)
}

func extractRapidOCRResult(res *rapidOCRResult) Result {
	out := Result{Backend: "rapidocr"}
	if res == nil || res.TextBlocks == nil || res.TextBlocksLength == 0 {
		return out
	}
	const maxBlocks = 4096
	n := int(res.TextBlocksLength)
	if n > maxBlocks {
		n = maxBlocks
	}
	blocks := unsafe.Slice(res.TextBlocks, n)
	var texts []string
	for i := range blocks {
		tb := &blocks[i]
		text := strings.TrimSpace(readRapidOCRBlockText(tb.Text, tb.TextLength))
		if text == "" {
			continue
		}
		rect := rapidOCRBoxRect(tb.BoxPoint, tb.BoxPointLength)
		texts = append(texts, text)
		out.Lines = append(out.Lines, Line{
			Text:  text,
			Rect:  rect,
			Words: splitLineWords(text, rect),
		})
	}
	out.Text = strings.Join(texts, "\n")
	return out
}

// readRapidOCRBlockText safely reads TEXT_BLOCK.text. Upstream OcrLiteCApi.cpp
// allocates calloc(text.size(), 1) and sets textLength = text.size() + 1, so we
// never read past textLength-1 bytes and stop early at any NUL byte.
func readRapidOCRBlockText(ptr *byte, textLen uint64) string {
	if ptr == nil || textLen <= 1 {
		return ""
	}
	const maxTextBytes = 1 << 20
	n := textLen - 1
	if n > maxTextBytes {
		n = maxTextBytes
	}
	raw := unsafe.Slice(ptr, int(n))
	if nul := bytes.IndexByte(raw, 0); nul >= 0 {
		raw = raw[:nul]
	}
	return string(raw)
}

func rapidOCRBoxRect(pts *rapidOCRPoint, count uint64) image.Rectangle {
	if pts == nil || count == 0 {
		return image.Rectangle{}
	}
	const maxPoints = 64
	n := int(count)
	if n > maxPoints {
		n = maxPoints
	}
	slice := unsafe.Slice(pts, n)
	minX, minY := slice[0].X, slice[0].Y
	maxX, maxY := minX, minY
	for _, p := range slice[1:] {
		if p.X < minX {
			minX = p.X
		}
		if p.Y < minY {
			minY = p.Y
		}
		if p.X > maxX {
			maxX = p.X
		}
		if p.Y > maxY {
			maxY = p.Y
		}
	}
	x0, y0 := int(math.Floor(minX)), int(math.Floor(minY))
	x1, y1 := int(math.Ceil(maxX)), int(math.Ceil(maxY))
	if x1 <= x0 {
		x1 = x0 + 1
	}
	if y1 <= y0 {
		y1 = y0 + 1
	}
	return image.Rect(x0, y0, x1, y1)
}

func splitLineWords(text string, rect image.Rectangle) []Word {
	fields := strings.Fields(text)
	if len(fields) <= 1 || rect.Empty() {
		return []Word{{Text: text, Rect: rect}}
	}
	totalRunes := 0
	for _, f := range fields {
		totalRunes += len([]rune(f))
	}
	if totalRunes <= 0 {
		return []Word{{Text: text, Rect: rect}}
	}
	width := rect.Dx()
	out := make([]Word, 0, len(fields))
	cursor := 0
	for i, f := range fields {
		rLen := len([]rune(f))
		x0 := rect.Min.X + cursor*width/totalRunes
		cursor += rLen
		x1 := rect.Min.X + cursor*width/totalRunes
		if i == len(fields)-1 || x1 <= x0 {
			if i == len(fields)-1 {
				x1 = rect.Max.X
			} else {
				x1 = x0 + 1
			}
		}
		out = append(out, Word{
			Text: f,
			Rect: image.Rect(x0, rect.Min.Y, x1, rect.Max.Y),
		})
	}
	return out
}

// RapidOCRPaths lists the expected files inside <dataDir>/ocr/.
type RapidOCRPaths struct {
	Dir      string
	DLL      string
	ONNXDLL  string
	DetModel string
	ClsModel string
	RecModel string
	KeysPath string
}

// ResolveRapidOCRPaths locates the installed RapidOCR ONNX DLL and PP-OCRv4 models.
func ResolveRapidOCRPaths(dataDir string) (RapidOCRPaths, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return RapidOCRPaths{}, errors.New("missing RapidOCR data directory")
	}
	unlockDir := lockRapidOCRDir(filepath.Join(trimmed, "ocr"))
	defer unlockDir()
	return resolveRapidOCRPathsLocked(trimmed)
}

func resolveRapidOCRPathsLocked(dataDir string) (RapidOCRPaths, error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return RapidOCRPaths{}, errors.New("missing RapidOCR data directory")
	}
	dir := filepath.Join(trimmed, "ocr")
	p := RapidOCRPaths{
		Dir:      dir,
		DLL:      filepath.Join(dir, "RapidOcrOnnx.dll"),
		ONNXDLL:  filepath.Join(dir, "onnxruntime.dll"),
		DetModel: filepath.Join(dir, "ch_PP-OCRv4_det_infer.onnx"),
		ClsModel: filepath.Join(dir, "ch_ppocr_mobile_v2.0_cls_infer.onnx"),
		RecModel: filepath.Join(dir, "ch_PP-OCRv4_rec_infer.onnx"),
		KeysPath: filepath.Join(dir, "ppocr_keys_v1.txt"),
	}
	for _, req := range []string{p.DLL, p.DetModel, p.RecModel, p.KeysPath} {
		if st, err := os.Stat(req); err != nil || st.IsDir() || st.Size() == 0 {
			return RapidOCRPaths{}, fmt.Errorf("missing RapidOCR file %s", filepath.Base(req))
		}
	}
	reqNames := []string{"RapidOcrOnnx.dll", "ch_PP-OCRv4_det_infer.onnx", "ch_PP-OCRv4_rec_infer.onnx", "ppocr_keys_v1.txt"}
	optNames := []string{"ch_ppocr_mobile_v2.0_cls_infer.onnx"}
	if dllImportsLibrary(p.DLL, "onnxruntime.dll") {
		if st, err := os.Stat(p.ONNXDLL); err != nil || st.IsDir() || st.Size() == 0 {
			return RapidOCRPaths{}, errors.New("missing RapidOCR dependency onnxruntime.dll required by RapidOcrOnnx.dll")
		}
		reqNames = append(reqNames, "onnxruntime.dll")
	} else {
		optNames = append(optNames, "onnxruntime.dll")
	}
	if err := verifyRapidOCRManifest(dir, reqNames, optNames); err != nil {
		return RapidOCRPaths{}, err
	}
	return p, nil
}

// IsRapidOCRInstalled reports whether all required RapidOCR files exist in dataDir.
func IsRapidOCRInstalled(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	_, err := ResolveRapidOCRPaths(dataDir)
	return err == nil
}
