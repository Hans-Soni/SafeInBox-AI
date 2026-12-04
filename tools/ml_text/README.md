# `tools/ml_text/` — Email Text ML Training Pipeline

Scripts for building the consolidated email text dataset, vocabulary, and training/exporting `extension/models/email-threat.onnx`.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `build_master_text_dataset.py` | Consolidates and deduplicates multiple email corpora into `master_emails.bin` with strict train/val/test separation. |
| `build_vocab.js` | Builds token-to-ID `email-vocab.json` for the email text model. |
| `dataset.py` | PyTorch `Dataset` / DataLoader utilities for tokenized email sequences. |
| `extract_text_features.js` | Node helper extracting normalized text tokens/features matching the runtime JS parser. |
| `ingest_feedback.js` | Converts exported user Safe/Threat text feedback into training-ready labeled samples. |
| `inspect_text.js` | CLI helper to inspect tokenization and heuristic output on sample email text. |
| `model.py` | PyTorch Multi-Scale n-gram CNN + Squeeze-and-Excitation architecture for email classification. |
| `train_master_text.py` | Trains and calibrates the production email model on `master_emails.bin` and exports `email-threat.onnx`. |
| `train_text.py` | Baseline/experimental email text model training script. |
