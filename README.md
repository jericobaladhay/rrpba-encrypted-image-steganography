# RRPBA Steganography: Encrypt-then-Hide Image Steganography

![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)

Experiment code for **"Secure Image Steganography Using RRPBA-Encrypted Payload Embedding"**, published in the *Bulletin of Electrical Engineering and Informatics* (see [Publication](#publication)).

A secret payload is first encrypted with [RRPBA](https://github.com/jericobaladhay/reduced-round-permutation-aes) (reduced-round, permutation-based AES) and then hidden in the least significant bits (LSB) of a cover image. Encrypting first means that even if the hidden bits are found and extracted, they remain unreadable without the key.

## What the experiments measure

| Script | Measures |
|---|---|
| `run_experiments.py` | Image quality (PSNR, MSE, SSIM), bit error rate, and timing for each step, at 25%, 50%, 75%, and 100% of embedding capacity |
| `robustness.py` | How the hidden data survives JPEG compression, resizing, and Gaussian noise applied to the stego image |
| `efficiency.py` | Encryption time, throughput, and peak memory of RRPBA versus AES-128, with standard deviation over repeated runs |

Results are written to `output/` as CSV files. The results from the published run are included: `results.csv`, `robustness_results.csv`, and `efficiency_results.csv`.

## Project structure

```
rrpba.py            RRPBA cipher (Python port of the TypeScript reference)
aes_ref.py          Pure-Python AES-128, the baseline for efficiency.py
stego.py            LSB embedding and extraction
metrics.py          MSE, PSNR, SSIM, and bit error rate
run_experiments.py  Quality and timing experiments
robustness.py       Channel attack experiments
efficiency.py       Cipher speed and memory benchmark
```

Both ciphers are pure Python with the same coding style, so the efficiency comparison isolates the algorithmic differences (6 rounds instead of 10, and a bit permutation instead of MixColumns) rather than implementation speed.

## Getting started

**Requirements:** Python 3.12 or newer

```bash
pip install -r requirements.txt
```

### Test images

The experiments use five standard 512x512 color test images from the [USC-SIPI Image Database](https://sipi.usc.edu/database/) (Miscellaneous volume): **Airplane**, **Baboon**, **Peppers**, **Sailboat**, and **Splash**. They are not redistributed here. Download them and save them in `images/` as TIFF, PNG, or BMP files, for example `images/Airplane.tiff`.

### Run

```bash
python run_experiments.py
python robustness.py
python efficiency.py
```

## Publication

"Secure image steganography using RRPBA-encrypted payload embedding," *Bulletin of Electrical Engineering and Informatics*, vol. 15, no. 5, pp. 4451-4464, Oct. 2026. [doi:10.11591/eei.v15i5.13374](https://doi.org/10.11591/eei.v15i5.13374)

## Security notice

This is research code. RRPBA runs fewer rounds than AES and has not been independently audited, and plain LSB embedding is detectable by statistical steganalysis. Use standard, audited cryptography for production systems.

## Author

**Jerico S. Baladhay**
[ORCID](https://orcid.org/0009-0005-5695-3163) · [Google Scholar](https://scholar.google.com/citations?user=nojRW-4AAAAJ)

## License

MIT
