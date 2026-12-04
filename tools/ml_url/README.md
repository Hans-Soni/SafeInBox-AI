# `tools/ml_url/` — URL Threat ML Training Pipeline

Scripts for building the consolidated URL dataset, extracting engineered features, and training/exporting `extension/models/url-threat.onnx`.

## Files in This Folder

| File | Purpose |
| --- | --- |
| `build_master_url_dataset.py` | Consolidates URL corpora into `master_urls.bin` with deterministic zero-leakage splits. |
| `dataset.py` | PyTorch `Dataset` / DataLoader utilities for URL feature vectors and character ID tensors. |
| `evaluate_all.py` | Evaluates trained URL checkpoints across accuracy, precision, recall, F1, and ROC-AUC. |
| `export_checkpoint.py` | Exports a trained PyTorch URL checkpoint to calibrated `url-threat.onnx`. |
| `extract_all.js` | Batch-extracts 32-dim features and 128-char tensors across URL datasets using `urlThreatParser.js`. |
| `extract_features.js` | Extracts runtime-identical URL features for single/list URL inputs. |
| `ingest_feedback.js` | Converts exported user Safe/Threat URL feedback into labeled training records. |
| `model.py` | PyTorch Inception Multi-Scale Character CNN + Squeeze-and-Excitation URL threat model. |
| `train.py` | Baseline URL model training script. |
| `train_combined.py` | Combined URL corpus training script. |
| `train_master_url.py` | Trains and temperature-calibrates the production URL model on `master_urls.bin` and exports `url-threat.onnx`. |
