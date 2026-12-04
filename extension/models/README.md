# `extension/models/` — Bundled ONNX Models & Vocabulary

Contains the locally bundled ONNX Runtime Web neural network models and tokenizer vocabulary for offline, privacy-first threat detection.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `url-threat.onnx` | Trained Inception Multi-Scale Character CNN model (`float32` `[1, 32]` engineered features + `int32` `[1, 128]` character IDs) for URL phishing/malware scoring. |
| `email-threat.onnx` | Trained Multi-Scale n-gram CNN model (`input_ids` and `attention_mask` `[1, max_length]`) for email text phishing/social-engineering classification. |
| `email-vocab.json` | Token-to-ID vocabulary mapping (`[PAD]`, `[UNK]`, `[CLS]`, `[SEP]`, `max_length`, `output_type`) used by `textMlWorker.js`. |
| `README.md` | Documentation of the local model files and their tensor/vocabulary contracts. |

## Notes

- All inference runs locally inside the browser; no inspected email text or URLs are required to leave the device.
- Heuristic analyzers remain active independently and fuse with model scores when models are loaded.
