# 🔗 `tools/ml_url/` — URL Threat Character CNN Training Pipeline

PyTorch training, feature extraction, evaluation, and ONNX export pipeline for **`extension/models/url-threat.onnx`** (194.2 KB, 91.76% accuracy, 0.9749 ROC-AUC).

## 📄 Files
| File | Purpose |
| :--- | :--- |
| `model.py` | Inception Multi-Scale Character CNN (`k=2,3,5,7`) with Squeeze-and-Excitation (SE) channel attention and Dual Pooling (Max + Avg, 192-dim). |
| `dataset.py` | PyTorch binary dataset loader for URL character sequences and handcrafted lexical features. |
| `build_master_url_dataset.py` | Consolidates 4 URL corpora (2,067,567 URLs) into `data/processed/url/master_urls.bin`. |
| `extract_features.js` / `extract_all.js` | Extracts fixed-length character tensors and lexical features from URL CSV corpora. |
| `ingest_feedback.js` | Incorporates verified user URL feedback into the URL training pipeline (strictly partitioned from email text). |
| `train.py` / `train_combined.py` / `train_master_url.py` | PyTorch training scripts with Focal Loss (`gamma=2.0`) and Temperature Scaling (`T=1.0586`). |
| `evaluate_all.py` | Evaluates trained checkpoints across holdout splits (accuracy, precision, recall, F1, ROC-AUC). |
| `export_checkpoint.py` | Exports the calibrated PyTorch checkpoint to `extension/models/url-threat.onnx`. |
