# Environment probe (step 0)

Probed on Windows 11, Python 3.11.9, fresh venv (`.venv/`).

## Result: ML-DSA backend = `dilithium-py` (pure Python, FIPS 204)

| Backend | Outcome |
|---|---|
| `liboqs-python` 0.16.0.2 | `pip install` succeeds, but importing `oqs` fails. It tries to download and build the native liboqs library, which needs `cmake` and a C compiler (MSVC/gcc/ninja). None are installed on this machine (`FileNotFoundError: [WinError 2]`). Not pursued further, per the 20-minute rule in the task. |
| `dilithium-py` | Installs with no native dependencies. ML-DSA-65 keygen, sign, verify all work; sizes pk 1952 B, sig 3309 B (match FIPS 204); verify returns False on a wrong message. **Chosen.** |

Why: it runs anywhere with `pip install`, so the repo is GitHub-clonable. It is slower than liboqs (C), so every benchmark result must be labelled with the backend. `OqsBackend` is still implemented behind the same `SignatureScheme` interface and is selected automatically if `oqs` imports (`pip install -e ".[oqs]"` plus a native liboqs build).

## Reproduce

```
python -m venv .venv
.venv\Scripts\activate          # Windows; use source .venv/bin/activate elsewhere
pip install -e ".[dev,bench]"
python -c "from dilithium_py.ml_dsa import ML_DSA_65 as M; pk,sk=M.keygen(); s=M.sign(sk,b'x'); print(M.verify(pk,b'x',s))"
```
