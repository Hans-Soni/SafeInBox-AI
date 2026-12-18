# 🧠 `tools/ml_text/` — Email Text Threat CNN Training Pipeline

PyTorch training, WordPiece feature extraction, evaluation, and ONNX export pipeline for **`extension/models/email-threat.onnx`** (4.64 MB, 96.17% accuracy, 0.9945 ROC-AUC).

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `model.py` | Multi-Scale n-gram CNN (`k=2,3,4,5`) with Squeeze-and-Excitation (SE) channel attention (256 channels) and Adaptive Concat Pooling (512-dim). |
| `dataset.py` | PyTorch binary dataset loader (`master_emails.bin`, `input_ids`, `attention_mask`, `labels`). |
| `build_master_text_dataset.py` | Consolidates 5 email corpora + feedback into `data/processed/text/master_emails.bin` with zero-leakage hashing. |
| `build_vocab.js` | Builds and exports the WordPiece vocabulary (`extension/models/email-vocab.json`). |
| `extract_text_features.js` | Pre-tokenizes email corpora into binary WordPiece tensors. |
| `ingest_feedback.js` | Incorporates verified user feedback labels into the training pipeline (separate from holdout test splits). |
| `inspect_text.js` | CLI tool to inspect tokenized WordPiece sequences and model predictions on sample text. |
| `train_master_text.py` | Full master training script with Focal Loss (`gamma=2.0`) and Temperature Scaling (`T=1.0656`). |
| `train_text.py` | Stage/corpus-specific training script for iterative experiments. |
