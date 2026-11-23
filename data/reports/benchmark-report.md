# QRGuard — Yöntem A / B / C Karşılaştırmalı Ölçüm Raporu

* **Üretim Zamanı (UTC):** 2026-11-23T12:45:57.1829854+00:00
* **Veri Seti:** `C:\Users\batu2\Desktop\bilgisayar\projeler\QRGuard\QRGuard\data\starter_dataset.csv`
* **ML Model Artefaktı:** `C:\Users\batu2\Desktop\bilgisayar\projeler\QRGuard\QRGuard\data\models\qrguard-url-model.zip`
* **Karar Eşiği:** `30` / 100
* **Örnek Dağılımı:** 120 toplam (60 zararlı, 60 zararsız)

## 1. Yöntem Karşılaştırma Özeti

| Yöntem | Durum | Accuracy | Precision | Recall | F1 | FPR | Ort. Süre (ms) | P95 Süre (ms) | Kanıt Kapsamı | Doğrulanmış Açıklama |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Method A | Aktif | 98.33 % | 100.00 % | 96.67 % | 98.31 % | 0.00 % | 0.003 | 0.004 | 100.00 % | 100.00 % |
| Method B | Aktif | 100.00 % | 100.00 % | 100.00 % | 100.00 % | 0.00 % | 0.039 | 0.028 | 100.00 % | 100.00 % |
| Method C | Aktif | 100.00 % | 100.00 % | 100.00 % | 100.00 % | 0.00 % | 0.010 | 0.006 | 100.00 % | 100.00 % |

## 2. Karışıklık Matrisi (TP / TN / FP / FN)

| Yöntem | TP | TN | FP | FN |
|---|---:|---:|---:|---:|
| Method A | 58 | 60 | 0 | 2 |
| Method B | 60 | 60 | 0 | 0 |
| Method C | 60 | 60 | 0 | 0 |

## 3. Hatalı Sınıflandırılan Örnekler

| Gerçek | URL | Yöntem A | Yöntem B | Yöntem C |
|---|---|---:|---:|---:|
| Zararlı (1) | `https://bit.ly/3xYzAbC` | 20 | 95.9 | 50.36 |
| Zararlı (1) | `https://tinyurl.com/yc8k9verify` | 20 | 96.74 | 50.7 |
