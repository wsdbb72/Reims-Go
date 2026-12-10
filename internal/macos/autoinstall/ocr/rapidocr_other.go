//go:build !windows

package ocr

import (
	"context"
	"errors"
	"image"
	"os"
	"path/filepath"
	"strings"
)

type RapidOCREngine struct{}

func NewRapidOCREngine(_ string) (*RapidOCREngine, error) {
	return nil, errors.New("rapidocr DLL loader is only supported on Windows")
}

func (e *RapidOCREngine) Name() string      { return "rapidocr" }
func (e *RapidOCREngine) MaxDimension() int { return 4096 }
func (e *RapidOCREngine) Recognize(_ context.Context, _ image.Image) (Result, error) {
	return Result{}, errors.New("rapidocr DLL loader is only supported on Windows")
}
func (e *RapidOCREngine) Close() error { return nil }

func IsRapidOCRInstalled(dataDir string) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	dir := filepath.Join(strings.TrimSpace(dataDir), "ocr")
	unlockDir := lockRapidOCRDir(dir)
	defer unlockDir()
	reqNames := []string{"RapidOcrOnnx.dll", "ch_PP-OCRv4_det_infer.onnx", "ch_PP-OCRv4_rec_infer.onnx", "ppocr_keys_v1.txt"}
	optNames := []string{"ch_ppocr_mobile_v2.0_cls_infer.onnx"}
	for _, f := range reqNames {
		if st, err := os.Stat(filepath.Join(dir, f)); err != nil || st.IsDir() || st.Size() == 0 {
			return false
		}
	}
	if dllImportsLibrary(filepath.Join(dir, "RapidOcrOnnx.dll"), "onnxruntime.dll") {
		if st, err := os.Stat(filepath.Join(dir, "onnxruntime.dll")); err != nil || st.IsDir() || st.Size() == 0 {
			return false
		}
		reqNames = append(reqNames, "onnxruntime.dll")
	} else {
		optNames = append(optNames, "onnxruntime.dll")
	}
	return verifyRapidOCRManifest(dir, reqNames, optNames) == nil
}
